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
