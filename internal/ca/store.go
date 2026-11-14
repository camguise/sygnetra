package ca

import (
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/camguise/sygnetra/internal/identity"
	"github.com/camguise/sygnetra/internal/storage"
)

type Metadata struct {
	ID              string    `json:"id"`
	Name            string    `json:"name"`
	IssuanceEnabled bool      `json:"issuance_enabled"`
	CreatedAt       time.Time `json:"created_at"`
}

type Record struct {
	Metadata
	Certificate        *x509.Certificate `json:"-"`
	HasPrivateKey      bool              `json:"has_private_key"`
	Invalid            bool              `json:"invalid"`
	Subject            string            `json:"subject"`
	Issuer             string            `json:"issuer"`
	NotBefore          time.Time         `json:"not_before"`
	NotAfter           time.Time         `json:"not_after"`
	PublicKeyAlgorithm string            `json:"public_key_algorithm"`
	ValidityStatus     string            `json:"validity_status,omitempty"`
	Operational        []string          `json:"operational,omitempty"`
	Eligible           bool              `json:"eligible"`
	keyUsable          bool
}

type Store struct{ root string }

func NewStore(root string) *Store { return &Store{root: root} }

func (s *Store) Create(name string, material Material) (Record, error) {
	if err := validateName(name); err != nil {
		return Record{}, err
	}
	cert, err := ParseCertificate(material.CertificateDER)
	if err != nil {
		return Record{}, err
	}
	if err := ValidateCertificate(cert); err != nil {
		return Record{}, err
	}
	if !cert.NotAfter.After(cert.NotBefore) {
		return Record{}, errors.New("CA certificate has invalid validity dates")
	}
	if len(material.PrivateKeyPEM) > 0 {
		key, err := ParsePrivateKey(material.PrivateKeyPEM)
		if err != nil {
			return Record{}, err
		}
		if !publicKeysMatch(cert.PublicKey, publicKey(key)) {
			return Record{}, errors.New("CA private key does not match certificate")
		}
		keyDER, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return Record{}, errors.New("cannot encode CA private key")
		}
		material.PrivateKeyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	}
	id, err := storage.NewResourceID(s.root, "cas", identity.CA)
	if err != nil {
		return Record{}, err
	}
	path, err := storage.ResourcePath(s.root, "cas", id, func(v string) bool { return identity.Validate(v, identity.CA) })
	if err != nil {
		return Record{}, err
	}
	tmp, err := os.MkdirTemp(filepath.Join(s.root, "cas"), ".ca-")
	if err != nil {
		return Record{}, fmt.Errorf("create CA staging directory: %w", err)
	}
	defer os.RemoveAll(tmp)
	if err := os.Chmod(tmp, 0700); err != nil {
		return Record{}, err
	}
	if err := writeFile(filepath.Join(tmp, "ca.crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}), 0644); err != nil {
		return Record{}, err
	}
	hasKey := len(material.PrivateKeyPEM) > 0
	if hasKey {
		if err := writeFile(filepath.Join(tmp, "ca.key"), material.PrivateKeyPEM, 0600); err != nil {
			return Record{}, err
		}
	}
	meta := Metadata{ID: id, Name: strings.TrimSpace(name), IssuanceEnabled: true, CreatedAt: time.Now().UTC()}
	if err := storage.WriteJSON(filepath.Join(tmp, "metadata.json"), meta); err != nil {
		return Record{}, err
	}
	if err := os.Rename(tmp, path); err != nil {
		return Record{}, fmt.Errorf("commit CA storage: %w", err)
	}
	return s.Get(id)
}

func (s *Store) Get(id string) (Record, error) {
	path, err := storage.ResourcePath(s.root, "cas", id, func(v string) bool { return identity.Validate(v, identity.CA) })
	if err != nil {
		return Record{}, err
	}
	metaBytes, err := safeRead(filepath.Join(path, "metadata.json"))
	if err != nil {
		return Record{}, fmt.Errorf("read CA metadata: %w", err)
	}
	var meta Metadata
	if err := json.Unmarshal(metaBytes, &meta); err != nil {
		return Record{}, err
	}
	if meta.ID != id || strings.TrimSpace(meta.Name) == "" {
		return Record{}, errors.New("invalid CA metadata")
	}
	certBytes, err := safeRead(filepath.Join(path, "ca.crt"))
	var cert *x509.Certificate
	var parseErr error
	if err != nil {
		parseErr = err
	} else {
		cert, parseErr = ParseCertificate(certBytes)
	}
	keyInfo, keyErr := os.Lstat(filepath.Join(path, "ca.key"))
	hasKey := keyErr == nil && keyInfo.Mode().IsRegular() && keyInfo.Mode()&os.ModeSymlink == 0
	if keyErr != nil && !errors.Is(keyErr, fs.ErrNotExist) {
		return Record{}, fmt.Errorf("inspect CA private key: %w", keyErr)
	}
	r := Record{Metadata: meta, Certificate: cert, HasPrivateKey: hasKey}
	if keyErr == nil && !hasKey {
		r.Invalid = true
	}
	if parseErr != nil {
		r.Invalid = true
	} else {
		r.Subject = cert.Subject.String()
		r.Issuer = cert.Issuer.String()
		r.NotBefore = cert.NotBefore
		r.NotAfter = cert.NotAfter
		switch key := cert.PublicKey.(type) {
		case *rsa.PublicKey:
			r.PublicKeyAlgorithm = fmt.Sprintf("RSA %d-bit", key.N.BitLen())
		case *ecdsa.PublicKey:
			r.PublicKeyAlgorithm = "ECDSA " + key.Curve.Params().Name
		default:
			r.PublicKeyAlgorithm = cert.PublicKeyAlgorithm.String()
		}
		if ValidateCertificate(cert) != nil || !cert.NotAfter.After(cert.NotBefore) {
			r.Invalid = true
		}
	}
	if hasKey {
		if keyInfo.Mode().Perm()&0077 != 0 {
			r.Invalid = true
		}
		keyBytes, err := safeRead(filepath.Join(path, "ca.key"))
		if err != nil {
			return Record{}, fmt.Errorf("read CA private key: %w", err)
		}
		key, err := ParsePrivateKey(keyBytes)
		if err != nil || cert == nil || !publicKeysMatch(cert.PublicKey, publicKey(key)) {
			r.Invalid = true
		} else {
			r.keyUsable = true
		}
	}
	return r, nil
}

// SigningKey returns the validated private key for an eligible issuing CA.
func (s *Store) SigningKey(id string) (any, error) {
	r, err := s.Get(id)
	if err != nil {
		return nil, err
	}
	if r.Certificate == nil || r.Invalid || !r.IssuanceEnabled || !r.HasPrivateKey || !r.keyUsable {
		return nil, errors.New("CA is not eligible to issue")
	}
	p, err := storage.ResourcePath(s.root, "cas", id, func(v string) bool { return identity.Validate(v, identity.CA) })
	if err != nil {
		return nil, err
	}
	b, err := safeRead(filepath.Join(p, "ca.key"))
	if err != nil {
		return nil, err
	}
	return ParsePrivateKey(b)
}

func (s *Store) List() ([]Record, error) {
	entries, err := os.ReadDir(filepath.Join(s.root, "cas"))
	if err != nil {
		return nil, err
	}
	out := make([]Record, 0, len(entries))
	for _, entry := range entries {
		if !entry.IsDir() || strings.HasPrefix(entry.Name(), ".") {
			continue
		}
		r, err := s.Get(entry.Name())
		if err != nil {
			return nil, fmt.Errorf("load CA %q: %w", entry.Name(), err)
		}
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name) })
	return out, nil
}

func (s *Store) Update(id, name string, enabled *bool) error {
	r, err := s.Get(id)
	if err != nil {
		return err
	}
	if name != "" {
		if err := validateName(name); err != nil {
			return err
		}
		r.Name = strings.TrimSpace(name)
	}
	if enabled != nil {
		r.IssuanceEnabled = *enabled
	}
	path, err := storage.ResourcePath(s.root, "cas", id, func(v string) bool { return identity.Validate(v, identity.CA) })
	if err != nil {
		return err
	}
	return storage.WriteJSON(filepath.Join(path, "metadata.json"), r.Metadata)
}

func validateName(name string) error {
	clean := strings.TrimSpace(name)
	if clean == "" {
		return errors.New("friendly name is required")
	}
	if len(clean) > 120 || strings.ContainsAny(clean, "\r\n\x00") {
		return errors.New("friendly name must be at most 120 characters and contain no line breaks")
	}
	return nil
}

func (s *Store) Delete(id string) error {
	if _, err := s.Get(id); err != nil {
		return err
	}
	certs := filepath.Join(s.root, "certificates")
	entries, err := os.ReadDir(certs)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		certPath := filepath.Join(certs, entry.Name())
		certInfo, statErr := os.Lstat(certPath)
		if statErr != nil {
			return statErr
		}
		if !certInfo.IsDir() || certInfo.Mode()&os.ModeSymlink != 0 {
			continue
		}
		b, err := safeRead(filepath.Join(certPath, "metadata.json"))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("inspect certificate association: %w", err)
		}
		var m struct {
			CAID string `json:"ca_id"`
		}
		if err := json.Unmarshal(b, &m); err != nil {
			return errors.New("cannot safely check CA associations")
		}
		if m.CAID == id {
			return errors.New("CA has associated server certificates")
		}
	}
	path, err := storage.ResourcePath(s.root, "cas", id, func(v string) bool { return identity.Validate(v, identity.CA) })
	if err != nil {
		return err
	}
	if err := os.RemoveAll(path); err != nil {
		return fmt.Errorf("delete CA files: %w", err)
	}
	return nil
}

func writeFile(path string, data []byte, mode fs.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func safeRead(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("storage file must be regular and not a symlink")
	}
	return os.ReadFile(path)
}

func ApplyStatus(r Record, warningDays, criticalDays int, now time.Time) Record {
	if r.Certificate != nil && r.Certificate.NotAfter.After(r.Certificate.NotBefore) {
		if now.Before(r.Certificate.NotBefore) {
			r.Invalid = true
		}
		remaining := r.Certificate.NotAfter.Sub(now)
		switch {
		case !r.Certificate.NotAfter.After(now):
			r.ValidityStatus = "Expired"
		case remaining > time.Duration(warningDays)*24*time.Hour:
			r.ValidityStatus = "Active"
		case remaining > time.Duration(criticalDays)*24*time.Hour:
			r.ValidityStatus = "Expiring soon"
		default:
			r.ValidityStatus = "Critical expiry"
		}
	}
	if !r.HasPrivateKey {
		r.Operational = append(r.Operational, "Missing private key")
	}
	if !r.IssuanceEnabled {
		r.Operational = append(r.Operational, "Issuance disabled")
	}
	if r.Invalid {
		r.Operational = append(r.Operational, "Invalid")
	}
	r.Eligible = !r.Invalid && r.Certificate != nil && !r.Certificate.NotBefore.After(now) && r.Certificate.NotAfter.After(now) && r.keyUsable && r.IssuanceEnabled
	return r
}
