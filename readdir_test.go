package smb2

import (
	"encoding/binary"
	"testing"
	"unicode/utf16"

	. "github.com/edulution-io/go-smb2/internal/smb2"
)

// dirInfoEntry builds one FILE_DIRECTORY_INFORMATION entry: 64 fixed bytes
// followed by the UTF-16LE name, with the given NextEntryOffset.
func dirInfoEntry(name string, next uint32) []byte {
	ws := utf16.Encode([]rune(name))
	b := make([]byte, 64+2*len(ws))
	binary.LittleEndian.PutUint32(b[0:4], next)
	binary.LittleEndian.PutUint32(b[60:64], uint32(2*len(ws)))
	for i, w := range ws {
		binary.LittleEndian.PutUint16(b[64+2*i:66+2*i], w)
	}
	return b
}

// idFullDirInfoEntry builds one FILE_ID_FULL_DIR_INFORMATION entry (MS-FSCC
// 2.4.24): 80 fixed bytes, FileAttributes at 56, EaSize at 64 and FileId at
// 72, followed by the UTF-16LE name. NextEntryOffset is 0.
func idFullDirInfoEntry(name string, attrs, eaSize uint32, fileId uint64) []byte {
	ws := utf16.Encode([]rune(name))
	b := make([]byte, 80+2*len(ws))
	binary.LittleEndian.PutUint32(b[56:60], attrs)
	binary.LittleEndian.PutUint32(b[60:64], uint32(2*len(ws)))
	binary.LittleEndian.PutUint32(b[64:68], eaSize)
	binary.LittleEndian.PutUint64(b[72:80], fileId)
	for i, w := range ws {
		binary.LittleEndian.PutUint16(b[80+2*i:82+2*i], w)
	}
	return b
}

// chainEntries links entries through NextEntryOffset, each padded to the
// 8-byte alignment MS-FSCC 2.4.24 requires.
func chainEntries(entries ...[]byte) []byte {
	var out []byte
	for i, e := range entries {
		if i < len(entries)-1 {
			n := (len(e) + 7) &^ 7
			binary.LittleEndian.PutUint32(e[0:4], uint32(n))
			e = append(e, make([]byte, n-len(e))...)
		}
		out = append(out, e...)
	}
	return out
}

func TestParseDirectoryEntries(t *testing.T) {
	first := dirInfoEntry("a.txt", 0)
	second := dirInfoEntry("b.txt", 0)
	binary.LittleEndian.PutUint32(first[0:4], uint32(len(first))) // NextEntryOffset

	fi, err := parseDirectoryEntries(append(append([]byte{}, first...), second...), FileDirectoryInformation)
	if err != nil {
		t.Fatalf("parseDirectoryEntries() = %v", err)
	}
	if len(fi) != 2 || fi[0].Name() != "a.txt" || fi[1].Name() != "b.txt" {
		t.Fatalf("got %d entries %v, want a.txt and b.txt", len(fi), fi)
	}
}

func TestParseDirectoryEntriesSkipsDotEntries(t *testing.T) {
	dot := dirInfoEntry(".", 0)
	dotdot := dirInfoEntry("..", 0)
	name := dirInfoEntry("a.txt", 0)
	binary.LittleEndian.PutUint32(dot[0:4], uint32(len(dot)))
	binary.LittleEndian.PutUint32(dotdot[0:4], uint32(len(dotdot)))

	output := append(append(append([]byte{}, dot...), dotdot...), name...)

	fi, err := parseDirectoryEntries(output, FileDirectoryInformation)
	if err != nil {
		t.Fatalf("parseDirectoryEntries() = %v", err)
	}
	if len(fi) != 1 || fi[0].Name() != "a.txt" {
		t.Fatalf("got %d entries %v, want a.txt alone", len(fi), fi)
	}
}

// A NextEntryOffset past the end of the output buffer must be rejected
// rather than sliced, which panicked.
func TestParseDirectoryEntriesRejectsOutOfRangeNextEntryOffset(t *testing.T) {
	for _, next := range []uint32{0xFFFFFFFF, 1 << 20, 75} {
		entry := dirInfoEntry("a.txt", next)

		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("parseDirectoryEntries() panicked on NextEntryOffset %d: %v", next, r)
				}
			}()
			if _, err := parseDirectoryEntries(entry, FileDirectoryInformation); err == nil {
				t.Errorf("parseDirectoryEntries() = nil error for NextEntryOffset %d past a %d-byte buffer, want an error",
					next, len(entry))
			}
		}()
	}
}

// NextEntryOffset must also advance past the entry just decoded, not merely
// stay inside the buffer, or the walk re-reads overlapping bytes as entry
// after entry and makes no progress.
func TestParseDirectoryEntriesRejectsNonAdvancingNextEntryOffset(t *testing.T) {
	output := make([]byte, 256)
	for off := 0; off+64 <= len(output); off += 8 {
		binary.LittleEndian.PutUint32(output[off:off+4], 8) // NextEntryOffset
	}
	binary.LittleEndian.PutUint32(output[192:196], 0) // terminate the chain

	fi, err := parseDirectoryEntries(output, FileDirectoryInformation)
	if err == nil {
		t.Errorf("parseDirectoryEntries() = %d entries, nil error for a chain stepping 8 bytes through 64-byte entries, want an error", len(fi))
	}
}

// A FileIdFullDirectoryInformation name starts at 80, so an entry ends 16
// bytes later than a FileDirectoryInformation entry of the same name: here a
// NextEntryOffset of 72 lands in the name of "ab.c" and must be refused,
// although it would clear the end of a 64-byte entry.
func TestParseDirectoryEntriesRejectsANextEntryInsideAFileIdFullName(t *testing.T) {
	entry := idFullDirInfoEntry("ab.c", 0, 0, 0)               // 80 + 8 bytes
	binary.LittleEndian.PutUint32(entry[0:4], 72)              // NextEntryOffset
	output := append(entry, make([]byte, 72+80-len(entry))...) // a whole entry at 72

	fi, err := parseDirectoryEntries(output, FileIdFullDirectoryInformation)
	if err == nil {
		t.Errorf("parseDirectoryEntries() = %d entries, nil error for a NextEntryOffset inside the name, want an error", len(fi))
	}
}

// MS-FSCC 2.4.24: EaSize holds the reparse tag (2.1.2.1) of an entry whose
// FileAttributes has FILE_ATTRIBUTE_REPARSE_POINT, and the length of its
// extended attributes otherwise. A caller telling a symbolic link from a
// deduplicated file goes by the tag, so an EA length must never pass for one.
func TestParseDirectoryEntriesReadsTheReparseTagOfAReparsePointOnly(t *testing.T) {
	output := chainEntries(
		idFullDirInfoEntry("link.txt", FILE_ATTRIBUTE_ARCHIVE|FILE_ATTRIBUTE_REPARSE_POINT, IO_REPARSE_TAG_SYMLINK, 0x0001000000000101),
		idFullDirInfoEntry("dedup.bin", FILE_ATTRIBUTE_ARCHIVE|FILE_ATTRIBUTE_SPARSE_FILE|FILE_ATTRIBUTE_REPARSE_POINT, IO_REPARSE_TAG_DEDUP, 0x0002000000000102),
		idFullDirInfoEntry("ea.txt", FILE_ATTRIBUTE_ARCHIVE, 0x48, 0x0003000000000103),
	)

	fi, err := parseDirectoryEntries(output, FileIdFullDirectoryInformation)
	if err != nil {
		t.Fatalf("parseDirectoryEntries() = %v", err)
	}
	want := []struct {
		name   string
		tag    uint32
		fileId uint64
	}{
		{"link.txt", IO_REPARSE_TAG_SYMLINK, 0x0001000000000101},
		{"dedup.bin", IO_REPARSE_TAG_DEDUP, 0x0002000000000102},
		{"ea.txt", 0, 0x0003000000000103},
	}
	if len(fi) != len(want) {
		t.Fatalf("got %d entries, want %d", len(fi), len(want))
	}
	for i, w := range want {
		st := fi[i].(*FileStat)
		if st.Name() != w.name || st.ReparseTag != w.tag || st.FileId != w.fileId {
			t.Errorf("entry %d = %s tag %#x id %#x, want %s tag %#x id %#x",
				i, st.Name(), st.ReparseTag, st.FileId, w.name, w.tag, w.fileId)
		}
	}
}

// ReadDirFull has to ask for the class it decodes: 64-byte
// FileDirectoryInformation entries read at FILE_ID_FULL_DIR_INFORMATION's
// offsets would yield names cut 16 bytes in and tags that are not there.
func TestReadDirFullAsksForFileIdFullDirectoryInformation(t *testing.T) {
	files := &fakeFiles{
		listing: idFullDirInfoEntry("dedup.bin", FILE_ATTRIBUTE_ARCHIVE|FILE_ATTRIBUTE_SPARSE_FILE|FILE_ATTRIBUTE_REPARSE_POINT, IO_REPARSE_TAG_DEDUP, 7),
	}
	sess, err := dialFake(t, &fakeServer{files: files})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sess.s.t.Close() }()

	share, err := sess.Mount("share")
	if err != nil {
		t.Fatal(err)
	}
	fi, err := share.ReadDirFull("dir")
	if err != nil {
		t.Fatal(err)
	}
	if len(fi) != 1 || fi[0].Name() != "dedup.bin" || fi[0].(*FileStat).ReparseTag != IO_REPARSE_TAG_DEDUP {
		t.Errorf("ReadDirFull() = %v, want dedup.bin tagged IO_REPARSE_TAG_DEDUP", fi)
	}

	var queries int
	for _, req := range files.requests {
		if PacketCodec(req).Command() != SMB2_QUERY_DIRECTORY {
			continue
		}
		queries++
		if c := QueryDirectoryRequestDecoder(req[64:]).FileInfoClass(); c != FileIdFullDirectoryInformation {
			t.Errorf("QUERY_DIRECTORY FileInformationClass = %d, want FileIdFullDirectoryInformation (%d)", c, FileIdFullDirectoryInformation)
		}
	}
	if queries == 0 {
		t.Error("ReadDirFull sent no QUERY_DIRECTORY")
	}
}
