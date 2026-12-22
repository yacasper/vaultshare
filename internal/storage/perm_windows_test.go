package storage

import (
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func checkPrivate(t *testing.T, path string, _ bool) {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	control, _, err := sd.Control()
	if err != nil {
		t.Fatal(err)
	}
	if control&windows.SE_DACL_PROTECTED == 0 {
		t.Errorf("%s inherits permissions: %s", path, sd)
	}
	acl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	// A missing list grants access to everyone. Windows may split one entry of a
	// directory into two: for the directory itself and for its future content.
	if acl == nil || acl.AceCount == 0 {
		t.Fatalf("%s has no access entries: %s", path, sd)
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	for i := range uint32(acl.AceCount) {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, i, &ace); err != nil {
			t.Fatal(err)
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart)) //nolint:gosec // The documented way to read the SID of an entry.
		if !sid.Equals(user.User.Sid) {
			t.Errorf("%s is accessible to %s: %s", path, sid, sd)
		}
	}
}
