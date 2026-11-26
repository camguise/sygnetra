// Package user stores provisioned application accounts. Authentication and
// authorization are intentionally implemented in later phases.
package user

import (
	"errors"
	"fmt"
	"net/mail"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/camguise/sygnetra/internal/identity"
	"github.com/camguise/sygnetra/internal/storage"
)

type Role string

const (
	Administrator Role = "Administrator"
	Operator      Role = "Operator"
	ReadOnly      Role = "Read-only"
)

type Record struct {
	ID        string    `json:"id"`
	Email     string    `json:"email"`
	Role      Role      `json:"role"`
	Enabled   bool      `json:"enabled"`
	Bootstrap bool      `json:"bootstrap,omitempty"`
	Deleted   bool      `json:"deleted,omitempty"`
	Issuer    string    `json:"issuer,omitempty"`
	Subject   string    `json:"subject,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

func (r Record) IdentityBound() bool { return r.Issuer != "" && r.Subject != "" }

func (r Record) Validate() error {
	if (r.Issuer == "") != (r.Subject == "") {
		return errors.New("user identity binding must contain both issuer and subject")
	}
	if !validRole(r.Role) {
		return errors.New("user record has an invalid role")
	}
	return nil
}

type Store struct {
	root string
	mu   *sync.Mutex
}

var storeLocks sync.Map

func NewStore(root string) *Store {
	lock, _ := storeLocks.LoadOrStore(filepath.Clean(root), &sync.Mutex{})
	return &Store{root: root, mu: lock.(*sync.Mutex)}
}

func normalizeEmail(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" || len(value) > 254 || strings.IndexFunc(value, unicode.IsControl) >= 0 {
		return "", errors.New("a valid email address is required")
	}
	parsed, err := mail.ParseAddress(value)
	if err != nil || parsed.Address != value || strings.Count(value, "@") != 1 {
		return "", errors.New("a valid email address is required")
	}
	parts := strings.Split(value, "@")
	if parts[0] == "" || parts[1] == "" || !strings.Contains(parts[1], ".") {
		return "", errors.New("a valid email address is required")
	}
	return strings.ToLower(value), nil
}

func validRole(role Role) bool { return role == Administrator || role == Operator || role == ReadOnly }

func (s *Store) path(id string) (string, error) {
	if !identity.Validate(id, identity.User) {
		return "", errors.New("invalid user identifier")
	}
	base, err := storage.ResourcePath(s.root, "users", id, func(candidate string) bool {
		return identity.Validate(candidate, identity.User)
	})
	if err != nil {
		return "", err
	}
	path := base + ".json"
	if info, err := os.Lstat(path); err == nil && (info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular()) {
		return "", errors.New("user metadata must be a regular file")
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	return path, nil
}

func (s *Store) listLocked() ([]Record, error) {
	entries, err := os.ReadDir(filepath.Join(s.root, "users"))
	if err != nil {
		return nil, err
	}
	users := make([]Record, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		id := strings.TrimSuffix(entry.Name(), ".json")
		path, err := s.path(id)
		if err != nil {
			return nil, err
		}
		var record Record
		if err := storage.ReadJSON(path, &record); err != nil {
			return nil, err
		}
		if record.ID != id {
			return nil, errors.New("user metadata identifier mismatch")
		}
		if err := record.Validate(); err != nil {
			return nil, err
		}
		users = append(users, record)
	}
	return users, nil
}

func (s *Store) List() ([]Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.listLocked()
}

func (s *Store) Get(id string) (Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	path, err := s.path(id)
	if err != nil {
		return Record{}, err
	}
	var record Record
	if err := storage.ReadJSON(path, &record); err != nil {
		return Record{}, err
	}
	if record.ID != id {
		return Record{}, errors.New("user metadata identifier mismatch")
	}
	if err := record.Validate(); err != nil {
		return Record{}, err
	}
	return record, nil
}

// Authenticate resolves an established issuer/subject binding, or binds a
// verified first-login email to exactly one enabled pre-provisioned account.
func (s *Store) Authenticate(issuer, subject, verifiedEmail string) (Record, error) {
	if issuer == "" || subject == "" || verifiedEmail == "" {
		return Record{}, errors.New("validated identity claims are required")
	}
	email, err := normalizeEmail(verifiedEmail)
	if err != nil {
		return Record{}, errors.New("verified email claim is invalid")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	users, err := s.listLocked()
	if err != nil {
		return Record{}, err
	}
	var bound, matching *Record
	for i := range users {
		u := &users[i]
		if u.Issuer == issuer && u.Subject == subject {
			if bound != nil {
				return Record{}, errors.New("identity is bound to multiple accounts")
			}
			bound = u
		}
		if strings.EqualFold(u.Email, email) && !u.Deleted {
			if matching != nil {
				return Record{}, errors.New("verified email matches multiple accounts")
			}
			matching = u
		}
	}
	if bound != nil {
		if !bound.Enabled || bound.Deleted {
			return Record{}, errors.New("account is disabled")
		}
		return *bound, nil
	}
	if matching == nil || !matching.Enabled || matching.Deleted {
		return Record{}, errors.New("account is not provisioned or enabled")
	}
	if matching.IdentityBound() {
		return Record{}, errors.New("account is already bound to another identity")
	}
	for _, u := range users {
		if u.IdentityBound() && u.Issuer == issuer && u.Subject == subject {
			return Record{}, errors.New("identity is already bound to another account")
		}
	}
	matching.Issuer, matching.Subject, matching.UpdatedAt = issuer, subject, time.Now().UTC()
	path, err := s.path(matching.ID)
	if err != nil {
		return Record{}, err
	}
	if err := storage.WriteJSON(path, *matching); err != nil {
		return Record{}, err
	}
	return *matching, nil
}

func (s *Store) Create(email string, role Role) (Record, error) {
	return s.create(email, role, false)
}

func (s *Store) create(email string, role Role, bootstrap bool) (Record, error) {
	normalized, err := normalizeEmail(email)
	if err != nil {
		return Record{}, err
	}
	if !validRole(role) {
		return Record{}, errors.New("select a valid role")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	users, err := s.listLocked()
	if err != nil {
		return Record{}, err
	}
	for _, existing := range users {
		if bootstrap && existing.Bootstrap {
			return existing, nil
		}
		if strings.EqualFold(existing.Email, normalized) {
			return Record{}, errors.New("a user with this email already exists")
		}
	}
	var id string
	for range 5 {
		id, err = identity.Generate(identity.User)
		if err != nil {
			return Record{}, err
		}
		path, pathErr := s.path(id)
		if pathErr != nil {
			return Record{}, pathErr
		}
		if _, pathErr = os.Lstat(path); errors.Is(pathErr, os.ErrNotExist) {
			break
		} else if pathErr != nil {
			return Record{}, pathErr
		}
		id = ""
	}
	if id == "" {
		return Record{}, errors.New("could not generate a unique user identifier")
	}
	now := time.Now().UTC()
	record := Record{ID: id, Email: normalized, Role: role, Enabled: true, Bootstrap: bootstrap, CreatedAt: now, UpdatedAt: now}
	path, err := s.path(id)
	if err != nil {
		return Record{}, err
	}
	if err := storage.WriteJSON(path, record); err != nil {
		return Record{}, err
	}
	return record, nil
}

// Bootstrap creates at most one bootstrap record. An existing marker is never
// changed, even when the environment value changes.
func (s *Store) Bootstrap(email string) (Record, bool, error) {
	if strings.TrimSpace(email) == "" {
		return Record{}, false, nil
	}
	if _, err := normalizeEmail(email); err != nil {
		return Record{}, false, fmt.Errorf("invalid BOOTSTRAP_ADMIN_EMAIL: %w", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	users, err := s.listLocked()
	if err != nil {
		return Record{}, false, err
	}
	for _, existing := range users {
		if existing.Bootstrap {
			return existing, false, nil
		}
	}
	normalized, _ := normalizeEmail(email)
	for _, existing := range users {
		if strings.EqualFold(existing.Email, normalized) {
			return Record{}, false, errors.New("BOOTSTRAP_ADMIN_EMAIL conflicts with an existing user")
		}
	}
	var id string
	for range 5 {
		id, err = identity.Generate(identity.User)
		if err != nil {
			return Record{}, false, err
		}
		path, pathErr := s.path(id)
		if pathErr != nil {
			return Record{}, false, pathErr
		}
		if _, pathErr = os.Lstat(path); errors.Is(pathErr, os.ErrNotExist) {
			break
		} else if pathErr != nil {
			return Record{}, false, pathErr
		}
		id = ""
	}
	if id == "" {
		return Record{}, false, errors.New("could not generate a unique user identifier")
	}
	now := time.Now().UTC()
	record := Record{ID: id, Email: normalized, Role: Administrator, Enabled: true, Bootstrap: true, CreatedAt: now, UpdatedAt: now}
	path, err := s.path(id)
	if err != nil {
		return Record{}, false, err
	}
	if err := storage.WriteJSON(path, record); err != nil {
		return Record{}, false, err
	}
	return record, true, nil
}

func (s *Store) Update(id, email string, role Role, enabled bool, actorID string) (Record, error) {
	normalized, err := normalizeEmail(email)
	if err != nil {
		return Record{}, err
	}
	if !validRole(role) {
		return Record{}, errors.New("select a valid role")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	users, err := s.listLocked()
	if err != nil {
		return Record{}, err
	}
	var target *Record
	enabledAdmins := 0
	for i := range users {
		u := &users[i]
		if u.ID == id {
			target = u
			continue
		}
		if strings.EqualFold(u.Email, normalized) {
			return Record{}, errors.New("a user with this email already exists")
		}
		if u.Enabled && !u.Deleted && u.Role == Administrator {
			enabledAdmins++
		}
	}
	if target == nil {
		return Record{}, os.ErrNotExist
	}
	if target.Deleted {
		return Record{}, errors.New("deleted user records cannot be modified")
	}
	if actorID != "" && actorID == id && (target.Role != role || target.Enabled != enabled) {
		return Record{}, errors.New("users cannot change their own role or enabled status")
	}
	if target.Role == Administrator && target.Enabled && (!enabled || role != Administrator) && enabledAdmins == 0 {
		return Record{}, errors.New("the last enabled Administrator cannot be disabled or demoted")
	}
	target.Email, target.Role, target.Enabled = normalized, role, enabled
	target.UpdatedAt = time.Now().UTC()
	path, err := s.path(id)
	if err != nil {
		return Record{}, err
	}
	if err := storage.WriteJSON(path, *target); err != nil {
		return Record{}, err
	}
	return *target, nil
}

func (s *Store) Delete(id, actorID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	users, err := s.listLocked()
	if err != nil {
		return err
	}
	var target *Record
	enabledAdmins := 0
	for i := range users {
		if users[i].ID == id {
			target = &users[i]
			continue
		}
		if users[i].Enabled && !users[i].Deleted && users[i].Role == Administrator {
			enabledAdmins++
		}
	}
	if target == nil {
		return os.ErrNotExist
	}
	if actorID != "" && actorID == id {
		return errors.New("users cannot delete their own account")
	}
	if target.Role == Administrator && target.Enabled && enabledAdmins == 0 {
		return errors.New("the last enabled Administrator cannot be deleted")
	}
	path, err := s.path(id)
	if err != nil {
		return err
	}
	if target.IdentityBound() || target.Bootstrap {
		target.Enabled, target.Deleted = false, true
		target.UpdatedAt = time.Now().UTC()
		return storage.WriteJSON(path, *target)
	}
	return os.Remove(path)
}
