package smb2

import (
	"testing"

	. "github.com/edulution-io/go-smb2/internal/smb2"
)

// MS-FSA 2.1.5.1.2.2 checks share access only for an open whose DesiredAccess
// has FILE_READ_DATA, FILE_EXECUTE, FILE_WRITE_DATA, FILE_APPEND_DATA or
// DELETE, and 2.1.5.14 needs only READ_CONTROL to query the Owner, Group and
// DACL. Any of those five bits in the open would make the descriptor of a file
// another client holds without read sharing fail with
// STATUS_SHARING_VIOLATION.
func TestShareGetSecurityDescriptor_OpensWithReadControlAloneAndSharesAll(t *testing.T) {
	admins := buildSID(1, 5, 32, 544) // BUILTIN\Administrators
	system := buildSID(1, 5, 18)
	files := &fakeFiles{
		securityDescriptor: buildSecurityDescriptor(SE_DACL_PRESENT, admins, system, nil,
			buildACL(2, buildACE(ACCESS_ALLOWED_ACE_TYPE, 0, 0x001F01FF, system))),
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
	sd, err := share.GetSecurityDescriptor(`dir\file.txt`)
	if err != nil {
		t.Fatal(err)
	}
	if sd.Owner == nil || sd.Owner.String() != "S-1-5-32-544" || sd.DACL == nil || len(sd.DACL.ACEs) != 1 {
		t.Errorf("GetSecurityDescriptor() = %+v, want the served descriptor", sd)
	}

	var creates, queries, closes int
	for _, req := range files.requests {
		switch PacketCodec(req).Command() {
		case SMB2_CREATE:
			creates++
			c := CreateRequestDecoder(req[64:])
			if c.DesiredAccess() != READ_CONTROL {
				t.Errorf("CREATE DesiredAccess = %#x, want READ_CONTROL (%#x) alone", c.DesiredAccess(), READ_CONTROL)
			}
			if want := uint32(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE); c.ShareAccess() != want {
				t.Errorf("CREATE ShareAccess = %#x, want %#x", c.ShareAccess(), want)
			}
		case SMB2_QUERY_INFO:
			queries++
			q := QueryInfoRequestDecoder(req[64:])
			want := uint32(OWNER_SECURITY_INFORMATION | GROUP_SECUIRTY_INFORMATION | DACL_SECUIRTY_INFORMATION)
			if q.InfoType() != INFO_SECURITY || q.AdditionalInformation() != want {
				t.Errorf("QUERY_INFO InfoType %d AdditionalInformation %#x, want %d and %#x",
					q.InfoType(), q.AdditionalInformation(), INFO_SECURITY, want)
			}
		case SMB2_CLOSE:
			closes++
		}
	}
	if creates != 1 || queries != 1 || closes != 1 {
		t.Errorf("sent %d CREATE, %d QUERY_INFO and %d CLOSE, want one of each", creates, queries, closes)
	}
}
