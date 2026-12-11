package config

import (
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

type Config struct {
	ListenAddress   string
	DataDir         string
	LogLevel        slog.Level
	OIDCIssuer      string
	OIDCClientID    string
	OIDCSecret      string
	OIDCRedirect    string
	OIDCDomain      string
	DevelopmentMode bool
}

func Load() (Config, error) {
	address := strings.TrimSpace(os.Getenv("LISTEN_ADDRESS"))
	if address == "" {
		address = "127.0.0.1:8080"
	}
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return Config{}, fmt.Errorf("invalid LISTEN_ADDRESS: %w", err)
	}
	if host == "" {
		return Config{}, fmt.Errorf("LISTEN_ADDRESS must specify an address; unauthenticated development service must not bind to all interfaces")
	}
	cfg := Config{ListenAddress: address}
	cfg.DevelopmentMode = strings.EqualFold(strings.TrimSpace(os.Getenv("DEVELOPMENT_MODE")), "true")
	cfg.OIDCIssuer = strings.TrimSpace(os.Getenv("OIDC_ISSUER_URL"))
	cfg.OIDCClientID = strings.TrimSpace(os.Getenv("OIDC_CLIENT_ID"))
	cfg.OIDCSecret = os.Getenv("OIDC_CLIENT_SECRET")
	cfg.OIDCRedirect = strings.TrimSpace(os.Getenv("OIDC_REDIRECT_URL"))
	cfg.OIDCDomain = strings.Trim(strings.ToLower(strings.TrimSpace(os.Getenv("ALLOWED_OIDC_DOMAIN"))), ".")
	configured := 0
	for _, value := range []string{cfg.OIDCIssuer, cfg.OIDCClientID, cfg.OIDCSecret, cfg.OIDCRedirect} {
		if value != "" {
			configured++
		}
	}
	if configured != 0 && configured != 4 {
		return Config{}, fmt.Errorf("OIDC_ISSUER_URL, OIDC_CLIENT_ID, OIDC_CLIENT_SECRET and OIDC_REDIRECT_URL must be configured together")
	}
	if configured == 4 {
		redirect, parseErr := url.Parse(cfg.OIDCRedirect)
		if parseErr != nil || redirect.Scheme == "" || redirect.Host == "" || redirect.User != nil || redirect.RawQuery != "" || redirect.Fragment != "" || redirect.Path != "/auth/callback" || (redirect.Scheme != "https" && !(redirect.Scheme == "http" && isLoopbackHost(redirect.Hostname()))) {
			return Config{}, fmt.Errorf("OIDC_REDIRECT_URL must be an HTTPS callback URL at /auth/callback (HTTP is allowed for loopback development)")
		}
		issuer, parseErr := url.Parse(cfg.OIDCIssuer)
		if parseErr != nil || issuer.Host == "" || issuer.User != nil || issuer.RawQuery != "" || issuer.Fragment != "" || (issuer.Scheme != "https" && !(issuer.Scheme == "http" && isLoopbackHost(issuer.Hostname()))) {
			return Config{}, fmt.Errorf("OIDC_ISSUER_URL must be a valid HTTPS issuer URL (HTTP is allowed for loopback development)")
		}
	}
	if host != "localhost" {
		ip, parseErr := netip.ParseAddr(host)
		if (parseErr != nil || !ip.IsLoopback()) && configured != 4 && !cfg.DevelopmentMode {
			return Config{}, fmt.Errorf("LISTEN_ADDRESS must use a loopback address during unauthenticated development")
		}
	}
	if cfg.DevelopmentMode && configured == 4 {
		return Config{}, fmt.Errorf("DEVELOPMENT_MODE cannot be enabled when OIDC is configured")
	}
	dir := strings.TrimSpace(os.Getenv("DATA_DIR"))
	if dir == "" {
		dir = "./data"
	}
	dir, err = filepath.Abs(dir)
	if err != nil {
		return Config{}, fmt.Errorf("resolve DATA_DIR: %w", err)
	}
	level := slog.LevelInfo
	switch strings.ToLower(strings.TrimSpace(os.Getenv("LOG_LEVEL"))) {
	case "", "info":
	case "debug":
		level = slog.LevelDebug
	case "warn", "warning":
		level = slog.LevelWarn
	case "error":
		level = slog.LevelError
	default:
		return Config{}, fmt.Errorf("LOG_LEVEL must be debug, info, warn or error")
	}
	cfg.DataDir, cfg.LogLevel = dir, level
	return cfg, nil
}

func isLoopbackHost(host string) bool {
	if host == "localhost" || strings.HasSuffix(strings.ToLower(host), ".localhost") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsLoopback()
}
