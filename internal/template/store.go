package template

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"unicode"

	"github.com/camguise/sygnetra/internal/identity"
	"github.com/camguise/sygnetra/internal/storage"
)

type Metadata struct {
	ID                 string `json:"id"`
	Name               string `json:"name"`
	Description        string `json:"description,omitempty"`
	Organization       string `json:"organization,omitempty"`
	OrganizationalUnit string `json:"organizational_unit,omitempty"`
	Country            string `json:"country,omitempty"`
	Province           string `json:"province,omitempty"`
	Locality           string `json:"locality,omitempty"`
	Algorithm          string `json:"algorithm"`
	KeyBits            int    `json:"key_bits,omitempty"`
	Curve              string `json:"curve,omitempty"`
	ValidityDays       int    `json:"validity_days"`
}
type Store struct{ root string }

func NewStore(root string) *Store { return &Store{root: root} }
func (s *Store) path(id string) (string, error) {
	if !identity.Validate(id, identity.Template) {
		return "", errors.New("invalid template identifier")
	}
	p := filepath.Join(s.root, "templates", id+".json")
	if i, e := os.Lstat(p); e == nil && (i.Mode()&os.ModeSymlink != 0 || !i.Mode().IsRegular()) {
		return "", errors.New("template file must be regular")
	}
	return p, nil
}
func (s *Store) List() ([]Metadata, error) {
	ents, e := os.ReadDir(filepath.Join(s.root, "templates"))
	if e != nil {
		return nil, e
	}
	var out []Metadata
	for _, x := range ents {
		if x.IsDir() || !strings.HasSuffix(x.Name(), ".json") {
			continue
		}
		id := strings.TrimSuffix(x.Name(), ".json")
		p, e := s.path(id)
		if e != nil {
			return nil, e
		}
		var m Metadata
		if e = storage.ReadJSON(p, &m); e != nil {
			return nil, e
		}
		if m.ID != id {
			return nil, errors.New("template metadata identifier mismatch")
		}
		out = append(out, m)
	}
	return out, nil
}
func (s *Store) Get(id string) (Metadata, error) {
	p, e := s.path(id)
	if e != nil {
		return Metadata{}, e
	}
	var m Metadata
	e = storage.ReadJSON(p, &m)
	if e != nil {
		return m, e
	}
	if m.ID != id {
		return Metadata{}, errors.New("template metadata identifier mismatch")
	}
	return m, nil
}
func (s *Store) Save(m Metadata) (Metadata, error) {
	m.Name = strings.TrimSpace(m.Name)
	if m.Name == "" || len(m.Name) > 120 {
		return m, errors.New("template name is required and limited to 120 characters")
	}
	if len(m.Description) > 500 || strings.IndexFunc(m.Name, unicode.IsControl) >= 0 || strings.IndexFunc(m.Description, unicode.IsControl) >= 0 {
		return m, errors.New("template name or description is too long or contains control characters")
	}
	for _, v := range []string{m.Organization, m.OrganizationalUnit, m.Country, m.Province, m.Locality} {
		if len(v) > 64 || strings.IndexFunc(v, unicode.IsControl) >= 0 {
			return m, errors.New("template subject defaults exceed their field limits or contain control characters")
		}
	}
	if m.Country != "" && (len(m.Country) != 2 || !((m.Country[0] >= 'A' && m.Country[0] <= 'Z' || m.Country[0] >= 'a' && m.Country[0] <= 'z') && (m.Country[1] >= 'A' && m.Country[1] <= 'Z' || m.Country[1] >= 'a' && m.Country[1] <= 'z'))) {
		return m, errors.New("template country must be a two-letter code")
	}
	if m.ValidityDays < 1 || m.ValidityDays > 3650 {
		return m, errors.New("validity must be between 1 and 3650 days")
	}
	switch m.Algorithm {
	case "rsa":
		if m.KeyBits == 0 {
			m.KeyBits = 2048
		}
		if m.KeyBits != 2048 && m.KeyBits != 3072 && m.KeyBits != 4096 {
			return m, errors.New("RSA key size must be 2048, 3072 or 4096")
		}
	case "ecdsa":
		if m.Curve == "" {
			m.Curve = "P-384"
		}
		if m.Curve != "P-256" && m.Curve != "P-384" {
			return m, errors.New("ECDSA curve must be P-256 or P-384")
		}
	default:
		return m, errors.New("algorithm must be RSA or ECDSA")
	}
	if m.ID == "" {
		for range 5 {
			id, e := identity.Generate(identity.Template)
			if e != nil {
				return m, e
			}
			p := filepath.Join(s.root, "templates", id+".json")
			if _, e = os.Lstat(p); errors.Is(e, os.ErrNotExist) {
				m.ID = id
				break
			} else if e != nil {
				return m, e
			}
		}
		if m.ID == "" {
			return m, errors.New("could not generate a unique template identifier")
		}
	}
	p, e := s.path(m.ID)
	if e != nil {
		return m, e
	}
	if e = storage.WriteJSON(p, m); e != nil {
		return m, e
	}
	return m, nil
}
func (s *Store) Duplicate(id string) (Metadata, error) {
	m, e := s.Get(id)
	if e != nil {
		return m, e
	}
	m.ID = ""
	m.Name += " copy"
	return s.Save(m)
}
func (s *Store) Delete(id string) error {
	p, e := s.path(id)
	if e != nil {
		return e
	}
	if _, e = s.Get(id); e != nil {
		return e
	}
	return os.Remove(p)
}
