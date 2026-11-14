package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/camguise/sygnetra/internal/storage"
)

type Settings struct {
	CAExpiryWarningDays  int `json:"ca_expiry_warning_days"`
	CAExpiryCriticalDays int `json:"ca_expiry_critical_days"`
}

func DefaultSettings() Settings { return Settings{CAExpiryWarningDays: 90, CAExpiryCriticalDays: 30} }

func (s Settings) Validate() error {
	if s.CAExpiryCriticalDays <= 0 || s.CAExpiryWarningDays < s.CAExpiryCriticalDays {
		return errors.New("CA expiry thresholds require critical > 0 and warning >= critical")
	}
	return nil
}

func LoadSettings(root string) (Settings, error) {
	path := filepath.Join(root, "config", "settings.json")
	var settings Settings
	if info, statErr := os.Lstat(path); statErr == nil && (!info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0) {
		return Settings{}, errors.New("application settings must be a regular file")
	} else if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
		return Settings{}, fmt.Errorf("inspect application settings: %w", statErr)
	}
	err := storage.ReadJSON(path, &settings)
	if errors.Is(err, os.ErrNotExist) {
		settings = DefaultSettings()
		if writeErr := storage.WriteJSON(path, settings); writeErr != nil {
			return Settings{}, fmt.Errorf("write default settings: %w", writeErr)
		}
		return settings, nil
	}
	if err != nil {
		return Settings{}, err
	}
	if err := settings.Validate(); err != nil {
		return Settings{}, fmt.Errorf("invalid application settings: %w", err)
	}
	return settings, nil
}
