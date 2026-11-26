package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/camguise/sygnetra/internal/storage"
)

func TestSaveSettingsPreservesUnknownAndDefaultTemplate(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "config"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "config", "settings.json"), []byte(`{"ca_expiry_warning_days":90,"ca_expiry_critical_days":30,"future_setting":"keep"}`), 0600); err != nil {
		t.Fatal(err)
	}
	s := Settings{CAExpiryWarningDays: 90, CAExpiryCriticalDays: 30, DefaultTemplateID: "tpl_aaaaaaaaaaaaaaaaaaaaaa"}
	if err := SaveSettings(root, s); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(root, "config", "settings.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"future_setting": "keep"`) || !strings.Contains(string(b), s.DefaultTemplateID) {
		t.Fatalf("settings not preserved: %s", b)
	}
}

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

func TestSettingsSurviveApplicationReload(t *testing.T) {
	root := t.TempDir()
	if err := storage.Initialize(root); err != nil {
		t.Fatal(err)
	}
	want := Settings{CAExpiryWarningDays: 180, CAExpiryCriticalDays: 45, DefaultTemplateID: "tpl_aaaaaaaaaaaaaaaaaaaaaa"}
	if err := SaveSettings(root, want); err != nil {
		t.Fatal(err)
	}
	// A fresh load models a process/container restart using the same data mount.
	got, err := LoadSettings(root)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("reloaded settings=%+v, want %+v", got, want)
	}
}

func TestSettingsThresholdValidation(t *testing.T) {
	for _, s := range []Settings{{CAExpiryWarningDays: 90, CAExpiryCriticalDays: 0}, {CAExpiryWarningDays: 0, CAExpiryCriticalDays: 1}, {CAExpiryWarningDays: -1, CAExpiryCriticalDays: 1}, {CAExpiryWarningDays: 3651, CAExpiryCriticalDays: 30}, {CAExpiryWarningDays: 90, CAExpiryCriticalDays: 3651}, {CAExpiryWarningDays: 29, CAExpiryCriticalDays: 30}} {
		if s.Validate() == nil {
			t.Fatalf("accepted invalid settings: %+v", s)
		}
	}
	if err := (Settings{CAExpiryWarningDays: 90, CAExpiryCriticalDays: 30}).Validate(); err != nil {
		t.Fatal(err)
	}
}
