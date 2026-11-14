package certificate

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/camguise/sygnetra/internal/ca"
	"github.com/camguise/sygnetra/internal/identity"
	"github.com/camguise/sygnetra/internal/storage"
	"software.sslmate.com/src/go-pkcs12"
)

type Metadata struct {
	ID                 string    `json:"id"`
	CAID               string    `json:"ca_id"`
	TemplateID         string    `json:"template_id,omitempty"`
	CommonName         string    `json:"common_name"`
	Organization       string    `json:"organization,omitempty"`
	OrganizationalUnit string    `json:"organizational_unit,omitempty"`
	Country            string    `json:"country,omitempty"`
	Province           string    `json:"province,omitempty"`
	Locality           string    `json:"locality,omitempty"`
	DNSNames           []string  `json:"dns_names,omitempty"`
	IPAddresses        []string  `json:"ip_addresses,omitempty"`
	CreatedAt          time.Time `json:"created_at"`
	Issuer             string    `json:"issuer"`
	Chain              [][]byte  `json:"chain,omitempty"`
}
type Record struct {
	Metadata
	Certificate   *x509.Certificate `json:"-"`
	HasPrivateKey bool
	Status        string
	KeyAlgorithm  string
	KeyParameters string
	Invalid       bool
}
type Input struct {
	TemplateID, CAID, CommonName, Organization, OrganizationalUnit, Country, Province, Locality, Algorithm string
	KeyBits                                                                                                int
	Curve                                                                                                  string
	ValidityDays                                                                                           int
	DNSNames, IPAddresses                                                                                  []string
}
type Material struct{ CertificateDER, PrivateKeyPEM []byte }
type Store struct {
	root string
	mu   sync.RWMutex
}

func NewStore(root string) *Store { return &Store{root: root} }
func (s *Store) dir(id string) (string, error) {
	return storage.ResourcePath(s.root, "certificates", id, func(v string) bool { return identity.Validate(v, identity.Certificate) })
}
func (s *Store) Create(meta Metadata, material Material) (Record, error) {
	cert, err := x509.ParseCertificate(material.CertificateDER)
	if err != nil {
		return Record{}, errors.New("invalid certificate")
	}
	if err = validateMetadata(meta, cert); err != nil {
		return Record{}, err
	}
	if len(material.PrivateKeyPEM) > 0 {
		key, e := ca.ParsePrivateKey(material.PrivateKeyPEM)
		if e != nil {
			return Record{}, e
		}
		if !keysMatch(cert.PublicKey, publicKey(key)) {
			return Record{}, errors.New("certificate and private key do not match")
		}
		der, e := x509.MarshalPKCS8PrivateKey(key)
		if e != nil {
			return Record{}, errors.New("cannot encode private key")
		}
		material.PrivateKeyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	}
	id, err := storage.NewResourceID(s.root, "certificates", identity.Certificate)
	if err != nil {
		return Record{}, err
	}
	meta.ID = id
	base, err := s.dir(id)
	if err != nil {
		return Record{}, err
	}
	tmp, err := os.MkdirTemp(filepath.Join(s.root, "certificates"), ".cert-")
	if err != nil {
		return Record{}, err
	}
	defer os.RemoveAll(tmp)
	if err = os.Chmod(tmp, 0700); err != nil {
		return Record{}, err
	}
	if err = write(filepath.Join(tmp, "certificate.crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}), 0644); err != nil {
		return Record{}, err
	}
	if len(material.PrivateKeyPEM) > 0 {
		if err = write(filepath.Join(tmp, "private.key"), material.PrivateKeyPEM, 0600); err != nil {
			return Record{}, err
		}
	}
	if err = storage.WriteJSON(filepath.Join(tmp, "metadata.json"), meta); err != nil {
		return Record{}, err
	}
	if err = os.Rename(tmp, base); err != nil {
		return Record{}, err
	}
	return s.Get(id)
}
func (s *Store) Get(id string) (Record, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.get(id)
}
func (s *Store) get(id string) (Record, error) {
	p, e := s.dir(id)
	if e != nil {
		return Record{}, e
	}
	if _, e = os.Lstat(filepath.Join(p, ".replacement", "commit.json")); e == nil {
		return Record{}, errors.New("certificate replacement recovery is required")
	} else if !errors.Is(e, os.ErrNotExist) {
		return Record{}, e
	}
	var m Metadata
	if e = storage.ReadJSON(filepath.Join(p, "metadata.json"), &m); e != nil {
		return Record{}, e
	}
	if m.ID != id || !identity.Validate(m.CAID, identity.CA) || (m.TemplateID != "" && !identity.Validate(m.TemplateID, identity.Template)) {
		return Record{}, errors.New("invalid certificate metadata")
	}
	b, e := safeRead(filepath.Join(p, "certificate.crt"))
	if e != nil {
		return Record{}, e
	}
	block, _ := pem.Decode(b)
	if block == nil || block.Type != "CERTIFICATE" {
		return Record{}, errors.New("invalid stored certificate")
	}
	c, e := x509.ParseCertificate(block.Bytes)
	if e != nil {
		return Record{}, e
	}
	ki, e := os.Lstat(filepath.Join(p, "private.key"))
	has := e == nil && ki.Mode().IsRegular() && ki.Mode()&os.ModeSymlink == 0
	if e != nil && !os.IsNotExist(e) {
		return Record{}, e
	}
	r := Record{Metadata: m, Certificate: c, HasPrivateKey: has, Status: status(c, time.Now())}
	if c.Subject.CommonName != m.CommonName {
		r.Invalid = true
		r.Status = "Invalid"
	}
	if has {
		if ki.Mode().Perm()&0077 != 0 {
			r.Invalid = true
			r.Status = "Invalid"
			r.HasPrivateKey = false
		} else {
			kb, ke := safeRead(filepath.Join(p, "private.key"))
			parsed, pe := ca.ParsePrivateKey(kb)
			if ke != nil || pe != nil || !keysMatch(c.PublicKey, publicKey(parsed)) {
				r.Invalid = true
				r.Status = "Invalid"
				r.HasPrivateKey = false
			}
		}
	}
	r.KeyAlgorithm, r.KeyParameters = keyInfo(c.PublicKey)
	return r, nil
}
func (s *Store) List() (out []Record, err error) {
	entries, e := os.ReadDir(filepath.Join(s.root, "certificates"))
	if e != nil {
		return nil, e
	}
	for _, x := range entries {
		if !x.IsDir() || strings.HasPrefix(x.Name(), ".") {
			continue
		}
		r, e := s.Get(x.Name())
		if e != nil {
			return nil, fmt.Errorf("load certificate %q: %w", x.Name(), e)
		}
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].CommonName) < strings.ToLower(out[j].CommonName) })
	return out, nil
}
func (s *Store) Delete(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, e := s.dir(id)
	if e != nil {
		return e
	}
	if _, e = s.get(id); e != nil {
		return e
	}
	if _, e = os.Lstat(filepath.Join(p, ".replacement")); e == nil {
		return errors.New("certificate replacement is in progress")
	} else if !errors.Is(e, os.ErrNotExist) {
		return e
	}
	tomb := filepath.Join(filepath.Dir(p), ".deleting-"+id)
	if e = os.Rename(p, tomb); e != nil {
		return e
	}
	if e = os.RemoveAll(tomb); e != nil {
		return fmt.Errorf("certificate files moved to deletion staging for cleanup: %w", e)
	}
	return syncDir(filepath.Dir(p))
}
func (s *Store) Bytes(id, name string) ([]byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	p, e := s.dir(id)
	if e != nil {
		return nil, e
	}
	if _, e = os.Lstat(filepath.Join(p, ".replacement", "commit.json")); e == nil {
		return nil, errors.New("certificate replacement recovery is required")
	} else if !errors.Is(e, os.ErrNotExist) {
		return nil, e
	}
	if name != "certificate.crt" && name != "private.key" {
		return nil, errors.New("invalid certificate file")
	}
	return safeRead(filepath.Join(p, name))
}
func (s *Store) Replace(id string, meta Metadata, material Material) error {
	return s.replace(id, meta, material)
}
func (s *Store) replace(id string, meta Metadata, m Material) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, e := s.dir(id)
	if e != nil {
		return e
	}
	_, e = s.get(id)
	if e != nil {
		return e
	}
	if meta.ID != id {
		return errors.New("certificate identifier cannot change")
	}
	cert, e := x509.ParseCertificate(m.CertificateDER)
	if e != nil {
		return e
	}
	if e = validateMetadata(meta, cert); e != nil {
		return e
	}
	if len(m.PrivateKeyPEM) > 0 {
		k, e := ca.ParsePrivateKey(m.PrivateKeyPEM)
		if e != nil || !keysMatch(cert.PublicKey, publicKey(k)) {
			return errors.New("replacement certificate and key do not match")
		}
	}
	stage := filepath.Join(p, ".replacement")
	if e = os.Mkdir(stage, 0700); e != nil {
		return e
	}
	committed := false
	defer func() {
		if !committed {
			_ = os.RemoveAll(stage)
		}
	}()
	if e = write(filepath.Join(stage, "certificate.new"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}), 0644); e != nil {
		return e
	}
	if len(m.PrivateKeyPEM) > 0 {
		if e = write(filepath.Join(stage, "key.new"), m.PrivateKeyPEM, 0600); e != nil {
			return e
		}
	}
	if e = storage.WriteJSON(filepath.Join(stage, "metadata.new"), meta); e != nil {
		return e
	}
	// Roll-forward journal: all new files are durable before the marker. On recovery, finish installing
	// the new certificate/key/metadata; never restore a partial old/new pair.
	marker := filepath.Join(stage, "commit.json")
	if e = storage.WriteJSON(marker, struct {
		ID     string `json:"id"`
		HasKey bool   `json:"has_key"`
	}{id, len(m.PrivateKeyPEM) > 0}); e != nil {
		return e
	}
	if e = syncDir(stage); e != nil {
		return e
	}
	committed = true
	if e = install(stage, p, "certificate.new", "certificate.crt"); e != nil {
		return e
	}
	if e = install(stage, p, "key.new", "private.key"); e != nil {
		return e
	}
	if len(m.PrivateKeyPEM) == 0 {
		if e = os.Remove(filepath.Join(p, "private.key")); e != nil && !errors.Is(e, os.ErrNotExist) {
			return e
		}
	}
	if e = install(stage, p, "metadata.new", "metadata.json"); e != nil {
		return e
	}
	if e = syncDir(p); e != nil {
		return e
	}
	if e = validateInstalled(p, id, len(m.PrivateKeyPEM) > 0); e != nil {
		return e
	}
	if e = os.RemoveAll(stage); e != nil {
		return e
	}
	committed = false
	return syncDir(p)
}
func (s *Store) Recover() error {
	root := filepath.Join(s.root, "certificates")
	entries, e := os.ReadDir(root)
	if e != nil {
		return e
	}
	for _, ent := range entries {
		if !ent.IsDir() {
			continue
		}
		if strings.HasPrefix(ent.Name(), ".deleting-") {
			id := strings.TrimPrefix(ent.Name(), ".deleting-")
			if !identity.Validate(id, identity.Certificate) {
				return errors.New("invalid certificate deletion staging directory")
			}
			if e = os.RemoveAll(filepath.Join(root, ent.Name())); e != nil {
				return e
			}
			continue
		}
		if strings.HasPrefix(ent.Name(), ".") {
			continue
		}
		p := filepath.Join(root, ent.Name())
		stage := filepath.Join(p, ".replacement")
		stageInfo, stageErr := os.Lstat(stage)
		if errors.Is(stageErr, os.ErrNotExist) {
			continue
		}
		if stageErr != nil {
			return stageErr
		}
		if !stageInfo.IsDir() || stageInfo.Mode()&os.ModeSymlink != 0 {
			return errors.New("certificate replacement stage must be a real directory")
		}
		if !identity.Validate(ent.Name(), identity.Certificate) {
			return errors.New("invalid certificate directory during recovery")
		}
		var marker struct {
			ID     string `json:"id"`
			HasKey bool   `json:"has_key"`
		}
		markerBytes, readErr := safeRead(filepath.Join(stage, "commit.json"))
		e = readErr
		if errors.Is(e, os.ErrNotExist) {
			_ = os.RemoveAll(stage)
			continue
		}
		if e != nil {
			return e
		}
		if e = json.Unmarshal(markerBytes, &marker); e != nil {
			return e
		}
		if marker.ID != ent.Name() {
			return errors.New("certificate recovery marker mismatch")
		}
		for _, pair := range [][2]string{{"certificate.new", "certificate.crt"}, {"key.new", "private.key"}, {"metadata.new", "metadata.json"}} {
			src := filepath.Join(stage, pair[0])
			if _, e = os.Lstat(src); e == nil {
				if e = install(stage, p, pair[0], pair[1]); e != nil {
					return e
				}
			} else if !os.IsNotExist(e) {
				return e
			}
		}
		if !marker.HasKey {
			if e = os.Remove(filepath.Join(p, "private.key")); e != nil && !errors.Is(e, os.ErrNotExist) {
				return e
			}
		}
		if e = syncDir(p); e != nil {
			return e
		}
		if e = validateInstalled(p, ent.Name(), marker.HasKey); e != nil {
			return fmt.Errorf("certificate recovery could not validate committed files: %w", e)
		}
		if e = os.RemoveAll(stage); e != nil {
			return e
		}
		if e = syncDir(p); e != nil {
			return e
		}
	}
	return nil
}

func validateInstalled(dir, id string, hasKey bool) error {
	var m Metadata
	if err := storage.ReadJSON(filepath.Join(dir, "metadata.json"), &m); err != nil {
		return err
	}
	if m.ID != id || !identity.Validate(m.CAID, identity.CA) {
		return errors.New("recovered metadata does not match resource")
	}
	b, err := safeRead(filepath.Join(dir, "certificate.crt"))
	if err != nil {
		return err
	}
	block, _ := pem.Decode(b)
	if block == nil || block.Type != "CERTIFICATE" {
		return errors.New("recovered certificate is invalid")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return err
	}
	if err = validateMetadata(m, cert); err != nil {
		return err
	}
	keyPath := filepath.Join(dir, "private.key")
	if !hasKey {
		if _, err = os.Lstat(keyPath); err == nil {
			return errors.New("unexpected private key after recovery")
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	kb, err := safeRead(keyPath)
	if err != nil {
		return err
	}
	key, err := ca.ParsePrivateKey(kb)
	if err != nil || !keysMatch(cert.PublicKey, publicKey(key)) {
		return errors.New("recovered certificate and private key do not match")
	}
	return nil
}

func validateMetadata(meta Metadata, cert *x509.Certificate) error {
	if !identity.Validate(meta.CAID, identity.CA) {
		return errors.New("valid issuing CA identifier is required")
	}
	if meta.TemplateID != "" && !identity.Validate(meta.TemplateID, identity.Template) {
		return errors.New("invalid template identifier")
	}
	if meta.CommonName != cert.Subject.CommonName {
		return errors.New("certificate metadata Common Name does not match certificate")
	}
	return nil
}

func Issue(in Input, issuer *x509.Certificate, key any, now time.Time) (Material, time.Time, error) {
	return IssueWithKey(in, issuer, key, nil, now)
}

func IssueWithKey(in Input, issuer *x509.Certificate, signingKey, existingKey any, now time.Time) (Material, time.Time, error) {
	in.CommonName = strings.TrimSpace(in.CommonName)
	if in.CommonName == "" || len(in.CommonName) > 64 {
		return Material{}, time.Time{}, errors.New("Common Name is required and must be at most 64 characters")
	}
	for _, field := range []struct {
		name, value string
		max         int
	}{{"organisation", in.Organization, 64}, {"organisational unit", in.OrganizationalUnit, 64}, {"country", in.Country, 2}, {"state or province", in.Province, 64}, {"locality", in.Locality, 64}} {
		if len(field.value) > field.max || strings.IndexFunc(field.value, unicode.IsControl) >= 0 {
			return Material{}, time.Time{}, fmt.Errorf("%s exceeds its maximum length or contains control characters", field.name)
		}
	}
	if strings.IndexFunc(in.CommonName, unicode.IsControl) >= 0 {
		return Material{}, time.Time{}, errors.New("Common Name must not contain control characters")
	}
	if in.Country != "" && (len(in.Country) != 2 || !asciiLetter(in.Country[0]) || !asciiLetter(in.Country[1])) {
		return Material{}, time.Time{}, errors.New("country must be a two-letter code")
	}
	if in.ValidityDays < 1 || in.ValidityDays > 3650 {
		return Material{}, time.Time{}, errors.New("validity must be between 1 and 3650 days")
	}
	dns, ips, e := validateSANs(in.DNSNames, in.IPAddresses)
	if e != nil {
		return Material{}, time.Time{}, e
	}
	if len(dns)+len(ips) == 0 {
		return Material{}, time.Time{}, errors.New("at least one DNS or IP SAN is required")
	}
	var priv any
	if existingKey != nil {
		priv = existingKey
		if !matchesAlgorithm(priv, in.Algorithm, in.KeyBits, in.Curve) {
			return Material{}, time.Time{}, errors.New("existing private key does not match selected key settings")
		}
	} else {
		switch strings.ToLower(in.Algorithm) {
		case "rsa":
			bits := in.KeyBits
			if bits == 0 {
				bits = 2048
			}
			if bits != 2048 && bits != 3072 && bits != 4096 {
				return Material{}, time.Time{}, errors.New("RSA key size must be 2048, 3072 or 4096")
			}
			priv, e = rsa.GenerateKey(rand.Reader, bits)
		case "ecdsa":
			curve := elliptic.P384()
			if in.Curve == "P-256" {
				curve = elliptic.P256()
			}
			if in.Curve != "" && in.Curve != "P-256" && in.Curve != "P-384" {
				return Material{}, time.Time{}, errors.New("ECDSA curve must be P-256 or P-384")
			}
			priv, e = ecdsa.GenerateKey(curve, rand.Reader)
		default:
			return Material{}, time.Time{}, errors.New("key algorithm must be RSA or ECDSA")
		}
		if e != nil {
			return Material{}, time.Time{}, e
		}
	}
	serial, e := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 159))
	if e != nil {
		return Material{}, time.Time{}, e
	}
	if serial.Sign() == 0 {
		serial.SetInt64(1)
	}
	notBefore := now.UTC().Add(-time.Minute)
	requested := now.UTC().Add(time.Duration(in.ValidityDays) * 24 * time.Hour)
	notAfter := requested
	if issuer.NotAfter.Before(notAfter) {
		notAfter = issuer.NotAfter
	}
	if !notAfter.After(now) {
		return Material{}, time.Time{}, errors.New("issuing CA expires before a new certificate can be valid")
	}
	t := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: in.CommonName, Organization: nonempty(in.Organization), OrganizationalUnit: nonempty(in.OrganizationalUnit), Country: nonempty(in.Country), Province: nonempty(in.Province), Locality: nonempty(in.Locality)}, NotBefore: notBefore, NotAfter: notAfter, BasicConstraintsValid: true, IsCA: false, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, DNSNames: dns, IPAddresses: ips}
	if _, ok := priv.(*rsa.PrivateKey); ok {
		t.KeyUsage |= x509.KeyUsageKeyEncipherment
	}
	der, e := x509.CreateCertificate(rand.Reader, t, issuer, publicKey(priv), signingKey)
	if e != nil {
		return Material{}, time.Time{}, fmt.Errorf("sign server certificate: %w", e)
	}
	kb, e := x509.MarshalPKCS8PrivateKey(priv)
	if e != nil {
		return Material{}, time.Time{}, e
	}
	return Material{der, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb})}, notAfter, nil
}

func matchesAlgorithm(key any, algorithm string, bits int, curve string) bool {
	switch k := key.(type) {
	case *rsa.PrivateKey:
		return algorithm == "rsa" && k.N.BitLen() >= 2048
	case *ecdsa.PrivateKey:
		return algorithm == "ecdsa" && (k.Curve == elliptic.P256() || k.Curve == elliptic.P384())
	default:
		return false
	}
}
func ParseImport(data, keyData []byte, password string) (Material, *x509.Certificate, [][]byte, error) {
	var cert *x509.Certificate
	var chain []*x509.Certificate
	trim := strings.TrimSpace(string(data))
	if strings.HasPrefix(trim, "-----BEGIN") {
		for len(strings.TrimSpace(trim)) > 0 {
			b, rest := pem.Decode([]byte(trim))
			if b == nil {
				return Material{}, nil, nil, errors.New("invalid certificate PEM")
			}
			trim = string(rest)
			if b.Type == "CERTIFICATE" {
				c, e := x509.ParseCertificate(b.Bytes)
				if e != nil {
					return Material{}, nil, nil, e
				}
				if cert == nil {
					cert = c
				} else {
					chain = append(chain, c)
				}
			}
		}
	}
	if cert == nil && len(password) > 0 || cert == nil && strings.HasSuffix(strings.ToLower(string(data)), ".p12") {
		_ = password
	}
	if cert == nil {
		if k, c, cs, e := pkcs12.DecodeChain(data, password); e == nil {
			cert = c
			chain = cs
			if len(keyData) == 0 {
				keyData, e = x509.MarshalPKCS8PrivateKey(k)
				if e != nil {
					return Material{}, nil, nil, e
				}
				keyData = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyData})
			}
		} else {
			cert, e = x509.ParseCertificate(data)
			if e != nil {
				return Material{}, nil, nil, errors.New("file is not a supported certificate or PKCS#12 bundle")
			}
		}
	}
	if cert.IsCA {
		return Material{}, nil, nil, errors.New("imported certificate must be a server certificate")
	}
	if !cert.NotAfter.After(cert.NotBefore) {
		return Material{}, nil, nil, errors.New("certificate has invalid validity dates")
	}
	if len(cert.ExtKeyUsage) > 0 {
		server := false
		for _, usage := range cert.ExtKeyUsage {
			if usage == x509.ExtKeyUsageServerAuth || usage == x509.ExtKeyUsageAny {
				server = true
			}
		}
		if !server {
			return Material{}, nil, nil, errors.New("certificate is not valid for TLS server authentication")
		}
	}
	switch k := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		if k.N.BitLen() < 2048 {
			return Material{}, nil, nil, errors.New("RSA certificate keys must be at least 2048 bits")
		}
	case *ecdsa.PublicKey:
		if k.Curve != elliptic.P256() && k.Curve != elliptic.P384() {
			return Material{}, nil, nil, errors.New("unsupported ECDSA certificate curve")
		}
	default:
		return Material{}, nil, nil, errors.New("unsupported server certificate key algorithm")
	}
	if len(keyData) > 0 {
		k, e := ca.ParsePrivateKey(keyData)
		if e != nil {
			return Material{}, nil, nil, e
		}
		if !keysMatch(cert.PublicKey, publicKey(k)) {
			return Material{}, nil, nil, errors.New("certificate and private key do not match")
		}
	}
	chainDER := make([][]byte, 0, len(chain))
	for _, c := range chain {
		chainDER = append(chainDER, c.Raw)
	}
	return Material{cert.Raw, keyData}, cert, chainDER, nil
}
func VerifyIssuer(cert, issuer *x509.Certificate) error {
	if cert == nil || issuer == nil || cert.CheckSignatureFrom(issuer) != nil {
		return errors.New("certificate signature does not match selected CA")
	}
	return nil
}
func status(c *x509.Certificate, now time.Time) string {
	switch {
	case c == nil || !c.NotAfter.After(c.NotBefore):
		return "Invalid"
	case !c.NotAfter.After(now):
		return "Expired"
	case now.Before(c.NotBefore):
		return "Invalid"
	case c.NotAfter.Sub(now) <= 30*24*time.Hour:
		return "Critical expiry"
	case c.NotAfter.Sub(now) <= 90*24*time.Hour:
		return "Expiring soon"
	default:
		return "Active"
	}
}
func validateSANs(dnsIn, ipIn []string) ([]string, []net.IP, error) {
	var dns []string
	var ips []net.IP
	for _, v := range dnsIn {
		v = strings.TrimSpace(strings.ToLower(v))
		if v == "" {
			continue
		}
		if strings.ContainsAny(v, " \t\r\n") || len(v) > 253 {
			return nil, nil, errors.New("invalid DNS SAN")
		}
		name := v
		if strings.HasPrefix(name, "*.") {
			name = name[2:]
		}
		if strings.Contains(name, "*") {
			return nil, nil, errors.New("wildcard is only allowed as the first DNS label")
		}
		for _, label := range strings.Split(name, ".") {
			if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
				return nil, nil, errors.New("invalid DNS SAN")
			}
			for _, r := range label {
				if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
					return nil, nil, errors.New("invalid DNS SAN")
				}
			}
		}
		dns = append(dns, v)
	}
	for _, v := range ipIn {
		ip := net.ParseIP(strings.TrimSpace(v))
		if ip == nil {
			return nil, nil, fmt.Errorf("invalid IP SAN %q", v)
		}
		ips = append(ips, ip)
	}
	return dns, ips, nil
}
func nonempty(v string) []string {
	if strings.TrimSpace(v) == "" {
		return nil
	}
	return []string{strings.TrimSpace(v)}
}
func asciiLetter(c byte) bool { return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' }
func publicKey(k any) any {
	switch x := k.(type) {
	case *rsa.PrivateKey:
		return &x.PublicKey
	case *ecdsa.PrivateKey:
		return &x.PublicKey
	}
	return nil
}
func keysMatch(a, b any) bool {
	x, e := x509.MarshalPKIXPublicKey(a)
	if e != nil {
		return false
	}
	y, e := x509.MarshalPKIXPublicKey(b)
	return e == nil && string(x) == string(y)
}
func keyInfo(k any) (string, string) {
	switch v := k.(type) {
	case *rsa.PublicKey:
		return "RSA", fmt.Sprintf("%d-bit", v.N.BitLen())
	case *ecdsa.PublicKey:
		return "ECDSA", v.Curve.Params().Name
	}
	return "Unknown", ""
}
func write(p string, b []byte, m os.FileMode) error {
	f, e := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, m)
	if e != nil {
		return e
	}
	if _, e = f.Write(b); e != nil {
		_ = f.Close()
		return e
	}
	if e = f.Sync(); e != nil {
		_ = f.Close()
		return e
	}
	return f.Close()
}
func safeRead(p string) ([]byte, error) {
	i, e := os.Lstat(p)
	if e != nil {
		return nil, e
	}
	if !i.Mode().IsRegular() || i.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("stored file must be regular")
	}
	return os.ReadFile(p)
}
func install(stage, dir, src, dst string) error {
	s := filepath.Join(stage, src)
	info, e := os.Lstat(s)
	if errors.Is(e, os.ErrNotExist) {
		return nil
	}
	if e != nil {
		return e
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("staged replacement file must be regular")
	}
	if e := os.Rename(s, filepath.Join(dir, dst)); e != nil {
		return e
	}
	return syncDir(dir)
}
func syncDir(path string) error {
	f, e := os.Open(path)
	if e != nil {
		return e
	}
	defer f.Close()
	return f.Sync()
}
