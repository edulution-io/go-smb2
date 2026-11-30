package smb2

import (
	"testing"

	. "github.com/edulution-io/go-smb2/internal/smb2"
)

// MS-SMB2 3.3.5.7: a server MUST set SMB2_SHARE_CAP_DFS in Capabilities for a
// DFS share and SHOULD set SMB2_SHAREFLAG_DFS and SMB2_SHAREFLAG_DFS_ROOT in
// ShareFlags. Windows sets neither flag (MS-SMB2 <297>, <298>); Samba sets
// both for an msdfs root. A caller reading ShareFlags alone misses Windows.
func TestShare_ReportsTheTreeConnectFlagsAndCapabilities(t *testing.T) {
	for _, tt := range []struct {
		name  string
		flags uint32
		caps  uint32
	}{
		{"Windows DFS share", SMB2_SHAREFLAG_MANUAL_CACHING, SMB2_SHARE_CAP_DFS},
		{"Samba msdfs root", SMB2_SHAREFLAG_DFS | SMB2_SHAREFLAG_DFS_ROOT, SMB2_SHARE_CAP_DFS},
	} {
		t.Run(tt.name, func(t *testing.T) {
			files := &fakeFiles{shareFlags: tt.flags, shareCapabilities: tt.caps}
			sess, err := dialFake(t, &fakeServer{files: files})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = sess.s.t.Close() }()

			share, err := sess.Mount("share")
			if err != nil {
				t.Fatal(err)
			}
			if got := share.ShareFlags(); got != tt.flags {
				t.Errorf("ShareFlags() = %#x, want %#x", got, tt.flags)
			}
			if got := share.Capabilities(); got != tt.caps {
				t.Errorf("Capabilities() = %#x, want %#x", got, tt.caps)
			}
		})
	}
}
