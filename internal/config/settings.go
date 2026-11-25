package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/camguise/sygnetra/internal/storage"
)

type Settings struct {
	CAExpiryWarningDays  int    `json:"ca_expiry_warning_days"`
	CAExpiryCriticalDays int    `json:"ca_expiry_critical_days"`
	DefaultTemplateID    string `json:"default_template_id,omitempty"`
}

func DefaultSettings() Settings { return Settings{CAExpiryWarningDays: 90, CAExpiryCriticalDays: 30} }

func (s Settings) Validate() error {
	if s.CAExpiryCriticalDays < 1 || s.CAExpiryCriticalDays > 3650 || s.CAExpiryWarningDays < 1 || s.CAExpiryWarningDays > 3650 || s.CAExpiryWarningDays < s.CAExpiryCriticalDays {
		return errors.New("CA expiry thresholds must be from 1 to 3650 days and critical must not exceed warning")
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

// SaveSettings updates known fields while preserving settings written by newer phases.
func SaveSettings(root string, settings Settings) error {
	if err := settings.Validate(); err != nil {
		return err
	}
	path := filepath.Join(root, "config", "settings.json")
	values := map[string]json.RawMessage{}
	if err := storage.ReadJSON(path, &values); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	for key, value := range map[string]any{"ca_expiry_warning_days": settings.CAExpiryWarningDays, "ca_expiry_critical_days": settings.CAExpiryCriticalDays} {
		b, err := json.Marshal(value)
		if err != nil {
			return err
		}
		values[key] = b
	}
	if settings.DefaultTemplateID == "" {
		delete(values, "default_template_id")
	} else {
		b, err := json.Marshal(settings.DefaultTemplateID)
		if err != nil {
			return err
		}
		values["default_template_id"] = b
	}
	return storage.WriteJSON(path, values)
}
