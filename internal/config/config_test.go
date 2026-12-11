package config

import "testing"

func TestLoadDefaultsToLoopback(t *testing.T) {
	t.Setenv("DEVELOPMENT_MODE", "")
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
	clearOIDC(t)
	t.Setenv("DEVELOPMENT_MODE", "")
	t.Setenv("LISTEN_ADDRESS", "0.0.0.0:8080")
	if _, err := Load(); err == nil {
		t.Fatal("Load accepted a non-loopback address")
	}
}

func clearOIDC(t *testing.T) {
	t.Helper()
	for _, key := range []string{"OIDC_ISSUER_URL", "OIDC_CLIENT_ID", "OIDC_CLIENT_SECRET", "OIDC_REDIRECT_URL", "ALLOWED_OIDC_DOMAIN"} {
		t.Setenv(key, "")
	}
}

func TestLoadOIDCAllowsNonLoopbackAndNormalizesAllowedDomain(t *testing.T) {
	clearOIDC(t)
	t.Setenv("DEVELOPMENT_MODE", "")
	t.Setenv("LISTEN_ADDRESS", "0.0.0.0:8080")
	t.Setenv("DATA_DIR", t.TempDir())
	t.Setenv("OIDC_ISSUER_URL", "https://accounts.google.com")
	t.Setenv("OIDC_CLIENT_ID", "client-id")
	t.Setenv("OIDC_CLIENT_SECRET", "secret")
	t.Setenv("OIDC_REDIRECT_URL", "https://sygnetra.example/auth/callback")
	t.Setenv("ALLOWED_OIDC_DOMAIN", "Example.COM")
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.OIDCDomain != "example.com" {
		t.Fatalf("domain = %q", cfg.OIDCDomain)
	}
}

func TestLoadAllowsExplicitContainerDevelopmentMode(t *testing.T) {
	clearOIDC(t)
	t.Setenv("DEVELOPMENT_MODE", "true")
	t.Setenv("LISTEN_ADDRESS", "0.0.0.0:8080")
	t.Setenv("DATA_DIR", t.TempDir())
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.DevelopmentMode {
		t.Fatal("development mode was not enabled")
	}
}

func TestLoadAllowsLocalhostOIDCIssuerAndCallback(t *testing.T) {
	clearOIDC(t)
	t.Setenv("DEVELOPMENT_MODE", "")
	t.Setenv("LISTEN_ADDRESS", "0.0.0.0:8080")
	t.Setenv("DATA_DIR", t.TempDir())
	t.Setenv("OIDC_ISSUER_URL", "http://oidc.localhost:8081/realms/sygnetra")
	t.Setenv("OIDC_CLIENT_ID", "test-client")
	t.Setenv("OIDC_CLIENT_SECRET", "test-secret")
	t.Setenv("OIDC_REDIRECT_URL", "https://sygnetra.localhost/auth/callback")
	if _, err := Load(); err != nil {
		t.Fatal(err)
	}
}

func TestLoadRejectsPartialOIDCConfiguration(t *testing.T) {
	clearOIDC(t)
	t.Setenv("DEVELOPMENT_MODE", "")
	t.Setenv("OIDC_CLIENT_ID", "client-id")
	if _, err := Load(); err == nil {
		t.Fatal("accepted partial OIDC configuration")
	}
}
