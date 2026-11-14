package config

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/camguise/sygnetra/internal/storage"
)

func TestLoadSettingsDefaultsAndPersists(t *testing.T) {
	root := t.TempDir()
	if err := storage.Initialize(root); err != nil {
		t.Fatal(err)
	}
	got, err := LoadSettings(root)
	if err != nil {
		t.Fatal(err)
	}
	if got != DefaultSettings() {
		t.Fatalf("settings=%+v", got)
	}
	info, err := os.Stat(filepath.Join(root, "config", "settings.json"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("settings permissions=%o", info.Mode().Perm())
	}
	again, err := LoadSettings(root)
	if err != nil || again != got {
		t.Fatalf("reload=(%+v,%v)", again, err)
	}
}

func TestSettingsThresholdValidation(t *testing.T) {
	for _, s := range []Settings{{CAExpiryWarningDays: 90, CAExpiryCriticalDays: 0}, {CAExpiryWarningDays: 29, CAExpiryCriticalDays: 30}} {
		if s.Validate() == nil {
			t.Fatalf("accepted invalid settings: %+v", s)
		}
	}
	if err := (Settings{CAExpiryWarningDays: 90, CAExpiryCriticalDays: 30}).Validate(); err != nil {
		t.Fatal(err)
	}
}
