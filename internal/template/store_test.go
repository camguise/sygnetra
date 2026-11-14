package template

import (
	"path/filepath"
	"testing"

	"github.com/camguise/sygnetra/internal/storage"
)

func TestTemplateCreateDuplicateEditAndDelete(t *testing.T) {
	root := filepath.Join(t.TempDir(), "data")
	if err := storage.Initialize(root); err != nil {
		t.Fatal(err)
	}
	s := NewStore(root)
	original, err := s.Save(Metadata{Name: "Default", Algorithm: "rsa", KeyBits: 2048, ValidityDays: 365})
	if err != nil {
		t.Fatal(err)
	}
	copy, err := s.Duplicate(original.ID)
	if err != nil {
		t.Fatal(err)
	}
	if copy.ID == original.ID || copy.Name != "Default copy" {
		t.Fatalf("duplicate=%#v", copy)
	}
	original.Name = "Edited"
	saved, err := s.Save(original)
	if err != nil || saved.ID != original.ID {
		t.Fatalf("edit=%#v err=%v", saved, err)
	}
	if err := s.Delete(copy.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get(copy.ID); err == nil {
		t.Fatal("deleted template remains")
	}
}

func TestTemplateRejectsUnsupportedParameters(t *testing.T) {
	s := NewStore(t.TempDir())
	if _, err := s.Save(Metadata{Name: "bad", Algorithm: "rsa", KeyBits: 1024, ValidityDays: 1}); err == nil {
		t.Fatal("accepted weak RSA size")
	}
	if _, err := s.Save(Metadata{Name: "bad", Algorithm: "ecdsa", Curve: "P-521", ValidityDays: 1}); err == nil {
		t.Fatal("accepted unsupported curve")
	}
}
