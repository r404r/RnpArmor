//go:build unix || windows

package mailpgp

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWorkspaceIdentityChangesWhenDirectoryIsReplaced(t *testing.T) {
	root := t.TempDir()
	active := filepath.Join(root, "active")
	if err := os.Mkdir(active, 0o700); err != nil {
		t.Fatal(err)
	}
	device, id, err := dirIdentity(active)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(active, filepath.Join(root, "previous")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(active, 0o700); err != nil {
		t.Fatal(err)
	}
	replacedDevice, replacedID, err := dirIdentity(active)
	if err != nil {
		t.Fatal(err)
	}
	if device == replacedDevice && id == replacedID {
		t.Fatal("replacement at the same path retained the previous workspace identity")
	}
	if checkDevice, checkID, err := dirIdentity(active); err != nil || checkDevice != replacedDevice || checkID != replacedID {
		t.Fatalf("the replacement directory has an unstable identity: %v", err)
	}
	regular := filepath.Join(root, "file")
	if err := os.WriteFile(regular, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := dirIdentity(regular); err == nil {
		t.Fatal("regular file accepted as a workspace directory")
	}
}
