package storage

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/camguise/sygnetra/internal/identity"
)

func TestInitializeRestrictsDirectoriesAndUniqueID(t *testing.T) {
	root := filepath.Join(t.TempDir(), "data")
	if err := Initialize(root); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(root, "cas"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0700 {
		t.Fatalf("cas directory permissions = %o", info.Mode().Perm())
	}
	id, err := NewResourceID(root, "cas", identity.CA)
	if err != nil {
		t.Fatal(err)
	}
	if !identity.Validate(id, identity.CA) {
		t.Fatalf("invalid generated ID %q", id)
	}
}

func TestWriteJSONAtomicallyAndRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "metadata.json")
	want := struct {
		Name string `json:"name"`
	}{Name: "example"}
	if err := WriteJSON(path, want); err != nil {
		t.Fatal(err)
	}
	var got struct {
		Name string `json:"name"`
	}
	if err := ReadJSON(path, &got); err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("got %#v, want %#v", got, want)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("metadata permissions = %o", info.Mode().Perm())
	}
}

func TestReadJSONRejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target.json")
	link := filepath.Join(dir, "metadata.json")
	if err := os.WriteFile(target, []byte(`{"name":"outside"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	var got map[string]string
	if err := ReadJSON(link, &got); err == nil {
		t.Fatal("ReadJSON accepted a symlink")
	}
}

func TestInitializeRejectsSymlinkRootBeforeCreatingChildren(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	link := filepath.Join(dir, "data")
	if err := os.Mkdir(target, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if err := Initialize(link); err == nil {
		t.Fatal("Initialize accepted a symlink root")
	}
	if _, err := os.Lstat(filepath.Join(target, "cas")); !os.IsNotExist(err) {
		t.Fatalf("Initialize created child through symlink: %v", err)
	}
}
