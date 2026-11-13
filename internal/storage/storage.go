package storage

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/camguise/sygnetra/internal/identity"
)

func Initialize(root string) error {
	for _, dir := range []string{root, "cas", "certificates", "templates", "users", "config"} {
		path := dir
		if dir != root {
			path = filepath.Join(root, dir)
		}
		if err := os.MkdirAll(path, 0700); err != nil {
			return fmt.Errorf("create data directory %q: %w", path, err)
		}
		info, err := os.Lstat(path)
		if err != nil {
			return fmt.Errorf("inspect data directory %q: %w", path, err)
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("data path %q must be a directory and not a symlink", path)
		}
		if err := os.Chmod(path, 0700); err != nil {
			return fmt.Errorf("restrict data directory %q: %w", path, err)
		}
	}
	return nil
}

func ReadJSON(path string, dst any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read JSON metadata: %w", err)
	}
	if err := json.Unmarshal(b, dst); err != nil {
		return fmt.Errorf("decode JSON metadata: %w", err)
	}
	return nil
}

func WriteJSON(path string, value any) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return fmt.Errorf("encode JSON metadata: %w", err)
	}
	dir := filepath.Dir(path)
	temp, err := os.CreateTemp(dir, ".metadata-*.tmp")
	if err != nil {
		return fmt.Errorf("create temporary metadata: %w", err)
	}
	name := temp.Name()
	defer os.Remove(name)
	if err := temp.Chmod(0600); err != nil {
		temp.Close()
		return fmt.Errorf("restrict temporary metadata: %w", err)
	}
	if _, err := temp.Write(data); err != nil {
		temp.Close()
		return fmt.Errorf("write temporary metadata: %w", err)
	}
	if err := temp.Sync(); err != nil {
		temp.Close()
		return fmt.Errorf("sync temporary metadata: %w", err)
	}
	if err := temp.Close(); err != nil {
		return fmt.Errorf("close temporary metadata: %w", err)
	}
	if err := os.Rename(name, path); err != nil {
		return fmt.Errorf("replace metadata: %w", err)
	}
	return nil
}

// ResourcePath validates the identifier before using it in a resource path.
func ResourcePath(root, collection, id string, valid func(string) bool) (string, error) {
	if !valid(id) || strings.ContainsAny(id, `/\\`) || id == "." || id == ".." {
		return "", errors.New("invalid resource identifier")
	}
	if collection == "" || collection == "." || collection == ".." || filepath.Base(collection) != collection || strings.ContainsAny(collection, `/\\`) {
		return "", errors.New("invalid resource collection")
	}
	base := filepath.Join(root, collection)
	info, err := os.Lstat(base)
	if err != nil {
		return "", fmt.Errorf("inspect resource collection: %w", err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("resource collection must be a directory and not a symlink")
	}
	path := filepath.Join(base, id)
	rel, err := filepath.Rel(base, path)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", errors.New("resource path escapes data directory")
	}
	if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("resource path must not be a symlink")
	} else if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", fmt.Errorf("inspect resource path: %w", err)
	}
	return path, nil
}

// NewResourceID retries if an identifier already has a filesystem entry.
func NewResourceID(root, collection string, kind identity.ResourceType) (string, error) {
	for range 5 {
		id, err := identity.Generate(kind)
		if err != nil {
			return "", fmt.Errorf("generate resource identifier: %w", err)
		}
		path, err := ResourcePath(root, collection, id, func(candidate string) bool {
			return identity.Validate(candidate, kind)
		})
		if err != nil {
			return "", err
		}
		if _, err := os.Lstat(path); errors.Is(err, fs.ErrNotExist) {
			return id, nil
		} else if err != nil {
			return "", fmt.Errorf("check resource identifier collision: %w", err)
		}
	}
	return "", errors.New("could not generate a unique resource identifier")
}
