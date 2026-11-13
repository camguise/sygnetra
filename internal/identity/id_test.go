package identity

import "testing"

func TestGenerateAndValidate(t *testing.T) {
	for _, kind := range []ResourceType{CA, Certificate, Template, User} {
		id, err := Generate(kind)
		if err != nil {
			t.Fatalf("Generate(%q): %v", kind, err)
		}
		if !Validate(id, kind) {
			t.Errorf("generated identifier %q did not validate", id)
		}
		if Validate(id, CA) && kind != CA {
			t.Errorf("identifier %q validated as the wrong resource type", id)
		}
	}
}

func TestValidateRejectsNonCanonicalIDs(t *testing.T) {
	for _, id := range []string{"ca_aaaaaaaaaaaaaaaaaaaaaa", "ca_aaaaaaaaaaaaaaaaaaaaa=", "ca_aaaaaaaaaaaaaaaaaaaaaaa", "cert_aaaaaaaaaaaaaaaaaaaaaa", "ca_../aaaaaaaaaaaaaaaaaaa"} {
		if Validate(id, CA) {
			t.Errorf("Validate(%q) = true, want false", id)
		}
	}
}
