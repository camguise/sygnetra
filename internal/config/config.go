package config

import (
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
)

type Config struct {
	ListenAddress string
	DataDir       string
	LogLevel      slog.Level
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
	if host != "localhost" {
		ip, parseErr := netip.ParseAddr(host)
		if parseErr != nil || !ip.IsLoopback() {
			return Config{}, fmt.Errorf("LISTEN_ADDRESS must use a loopback address during unauthenticated development")
		}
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
	return Config{ListenAddress: address, DataDir: dir, LogLevel: level}, nil
}
