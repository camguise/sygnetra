package config

import "testing"

func TestLoadDefaultsToLoopback(t *testing.T) {
	t.Setenv("LISTEN_ADDRESS", "")
	t.Setenv("DATA_DIR", t.TempDir())
	t.Setenv("LOG_LEVEL", "")
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ListenAddress != "127.0.0.1:8080" {
		t.Fatalf("listen address = %q", cfg.ListenAddress)
	}
}

func TestLoadRejectsNonLoopbackListenAddress(t *testing.T) {
	t.Setenv("LISTEN_ADDRESS", "0.0.0.0:8080")
	if _, err := Load(); err == nil {
		t.Fatal("Load accepted a non-loopback address")
	}
}
