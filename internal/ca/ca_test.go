package ca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/camguise/sygnetra/internal/storage"
)

func TestGenerateRSAAndECDSARootCA(t *testing.T) {
	for _, tc := range []struct {
		name, algorithm string
		bits            int
	}{{"rsa-default", "", 4096}, {"ecdsa", "ecdsa", 0}} {
		t.Run(tc.name, func(t *testing.T) {
			mat, err := Generate(CreateInput{Name: "Test CA", CommonName: "test.example", Algorithm: tc.algorithm}, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			cert, err := x509.ParseCertificate(mat.CertificateDER)
			if err != nil {
				t.Fatal(err)
			}
			if err := ValidateCertificate(cert); err != nil {
				t.Fatal(err)
			}
			if !cert.BasicConstraintsValid || !cert.IsCA || cert.MaxPathLen != 0 || !cert.MaxPathLenZero || cert.KeyUsage&(x509.KeyUsageCertSign|x509.KeyUsageCRLSign) != (x509.KeyUsageCertSign|x509.KeyUsageCRLSign) {
				t.Fatalf("incorrect CA extensions: %#v", cert)
			}
			basicConstraintsCritical := false
			for _, ext := range cert.Extensions {
				if ext.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 19}) {
					basicConstraintsCritical = ext.Critical
				}
			}
			if !basicConstraintsCritical {
				t.Fatal("basic constraints extension is not critical")
			}
			if err := cert.CheckSignatureFrom(cert); err != nil {
				t.Fatalf("certificate is not self-signed: %v", err)
			}
			switch key := cert.PublicKey.(type) {
			case *rsa.PublicKey:
				if tc.bits > 0 && key.N.BitLen() != tc.bits {
					t.Fatalf("RSA key bits=%d", key.N.BitLen())
				}
			case *ecdsa.PublicKey:
				if key.Curve != elliptic.P384() {
					t.Fatalf("ECDSA curve=%s", key.Curve)
				}
			default:
				t.Fatalf("unexpected key type %T", cert.PublicKey)
			}
		})
	}
}

func TestParseImportPEMDERCombinedAndKeyMatch(t *testing.T) {
	mat, err := Generate(CreateInput{Name: "import", CommonName: "import.example", Algorithm: "ecdsa"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	pemCert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: mat.CertificateDER})
	if _, err := ParseImport(pemCert, nil); err != nil {
		t.Fatalf("PEM without key: %v", err)
	}
	if _, err := ParseImport(mat.CertificateDER, nil); err != nil {
		t.Fatalf("DER without key: %v", err)
	}
	if _, err := ParseImport(mat.CertificateDER, mat.PrivateKeyPEM); err != nil {
		t.Fatalf("matching key: %v", err)
	}
	combined := append(append([]byte{}, pemCert...), mat.PrivateKeyPEM...)
	c, k, err := ParseCombinedPEM(combined)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseImport(c, k); err != nil {
		t.Fatalf("combined PEM import: %v", err)
	}
	other, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	otherDER, _ := x509.MarshalPKCS8PrivateKey(other)
	otherPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: otherDER})
	if _, err := ParseImport(pemCert, otherPEM); err == nil {
		t.Fatal("accepted mismatched private key")
	}
}

func TestParseTraditionalRSAPrivateKey(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	raw := x509.MarshalPKCS1PrivateKey(key)
	parsed, err := ParsePrivateKey(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: raw}))
	if err != nil {
		t.Fatal(err)
	}
	if !publicKeysMatch(&key.PublicKey, publicKey(parsed)) {
		t.Fatal("traditional RSA key did not round trip")
	}
}

func TestEncryptedPEMPrivateKeyHasClearUnsupportedError(t *testing.T) {
	data := pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: []byte("opaque")})
	if _, err := ParsePrivateKey(data); err == nil || !strings.Contains(err.Error(), "encrypted PEM private keys are not supported") {
		t.Fatalf("encrypted key error=%v", err)
	}
}

func TestCAImportRejectsEmbeddedPrivateKeyAndAmbiguousPEM(t *testing.T) {
	mat, err := Generate(CreateInput{Name: "root", CommonName: "root.test", Algorithm: "ecdsa", ValidityDays: 365}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: mat.CertificateDER})
	combined := append(append([]byte{}, certPEM...), mat.PrivateKeyPEM...)
	if _, err = ParseImport(combined, nil); err == nil || !strings.Contains(err.Error(), "separate private-key field") {
		t.Fatalf("embedded CA key error=%v", err)
	}
	if _, err = ParseImport(append(certPEM, []byte("-----BEGIN UNKNOWN-----\nYWJj\n-----END UNKNOWN-----\n")...), nil); err == nil {
		t.Fatal("unsupported PEM block was ignored")
	}
}

func TestIncompleteImportAndFilesystemFailure(t *testing.T) {
	if _, _, err := ParseCombinedPEM([]byte("-----BEGIN CERTIFICATE-----\nbad")); err == nil {
		t.Fatal("accepted incomplete combined PEM")
	}
	if _, err := ParseImport(nil, nil); err == nil {
		t.Fatal("accepted import without certificate")
	}
	store := NewStore(filepath.Join(t.TempDir(), "missing-root"))
	material, err := Generate(CreateInput{Name: "storage failure", CommonName: "storage.example", Algorithm: "ecdsa"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Create("storage failure", material); err == nil {
		t.Fatal("created CA when the storage root was unavailable")
	}
}

func TestValidityStatusesAreExclusiveAndOperationalConditionsIndependent(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		days int
		want string
	}{{91, "Active"}, {90, "Expiring soon"}, {31, "Expiring soon"}, {30, "Critical expiry"}, {1, "Critical expiry"}, {0, "Expired"}, {-1, "Expired"}} {
		r := Record{Metadata: Metadata{IssuanceEnabled: false}, Certificate: &x509.Certificate{NotBefore: now.Add(-48 * time.Hour), NotAfter: now.Add(time.Duration(tc.days) * 24 * time.Hour)}, Invalid: true}
		r = ApplyStatus(r, 90, 30, now)
		if r.ValidityStatus != tc.want {
			t.Errorf("%d days: status=%q want %q", tc.days, r.ValidityStatus, tc.want)
		}
		if len(r.Operational) != 3 {
			t.Errorf("conditions=%v", r.Operational)
		}
		if r.Eligible {
			t.Error("invalid/missing-key/disabled CA eligible")
		}
	}
	noCert := ApplyStatus(Record{Invalid: true}, 90, 30, now)
	if noCert.ValidityStatus != "" || len(noCert.Operational) != 3 || noCert.Operational[2] != "Invalid" {
		t.Fatalf("indeterminate validity produced status: %#v", noCert)
	}
}

func TestIssuanceEligibilityRequiresValidMatchingEnabledKey(t *testing.T) {
	mat, err := Generate(CreateInput{Name: "eligibility", CommonName: "eligible.example", Algorithm: "ecdsa"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(mat.CertificateDER)
	rec := Record{Metadata: Metadata{IssuanceEnabled: true}, Certificate: cert, HasPrivateKey: true, keyUsable: true}
	rec = ApplyStatus(rec, 90, 30, time.Now())
	if !rec.Eligible {
		t.Fatal("valid CA should be eligible")
	}
	rec.IssuanceEnabled = false
	if ApplyStatus(rec, 90, 30, time.Now()).Eligible {
		t.Fatal("disabled CA eligible")
	}
	rec.IssuanceEnabled = true
	rec.keyUsable = false
	if ApplyStatus(rec, 90, 30, time.Now()).Eligible {
		t.Fatal("CA with unusable key eligible")
	}
}

func TestStoreKeylessImportAndAssociationBlocksDelete(t *testing.T) {
	root := filepath.Join(t.TempDir(), "data")
	if err := storage.Initialize(root); err != nil {
		t.Fatal(err)
	}
	mat, err := Generate(CreateInput{Name: "stored", CommonName: "stored.example", Algorithm: "ecdsa"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	store := NewStore(root)
	rec, err := store.Create("stored", Material{CertificateDER: mat.CertificateDER})
	if err != nil {
		t.Fatal(err)
	}
	if rec.HasPrivateKey {
		t.Fatal("keyless import stored a private key")
	}
	if err := storage.Initialize(root); err != nil {
		t.Fatal(err)
	}
	certDir := filepath.Join(root, "certificates", "cert_aaaaaaaaaaaaaaaaaaaaaa")
	if err := os.Mkdir(certDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(certDir, "metadata.json"), []byte(`{"ca_id":"`+rec.ID+`"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := store.Delete(rec.ID); err == nil {
		t.Fatal("deleted CA with associated certificate")
	}
}

func TestStorePrivateKeyPermissionsAndManagement(t *testing.T) {
	root := filepath.Join(t.TempDir(), "data")
	if err := storage.Initialize(root); err != nil {
		t.Fatal(err)
	}
	material, err := Generate(CreateInput{Name: "managed", CommonName: "managed.example", Algorithm: "ecdsa"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	store := NewStore(root)
	record, err := store.Create("managed", material)
	if err != nil {
		t.Fatal(err)
	}
	keyInfo, err := os.Stat(filepath.Join(root, "cas", record.ID, "ca.key"))
	if err != nil {
		t.Fatal(err)
	}
	if keyInfo.Mode().Perm() != 0600 {
		t.Fatalf("private key permissions=%o", keyInfo.Mode().Perm())
	}
	disabled := false
	if err := store.Update(record.ID, "renamed", &disabled); err != nil {
		t.Fatal(err)
	}
	updated, err := store.Get(record.ID)
	if err != nil {
		t.Fatal(err)
	}
	if updated.Name != "renamed" || updated.IssuanceEnabled {
		t.Fatalf("management update not persisted: %+v", updated.Metadata)
	}
	if err := store.Delete(record.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Get(record.ID); err == nil {
		t.Fatal("deleted CA still exists")
	}
}

func TestMissingStoredCertificateIsInvalidWithoutValidityStatus(t *testing.T) {
	root := filepath.Join(t.TempDir(), "data")
	if err := storage.Initialize(root); err != nil {
		t.Fatal(err)
	}
	mat, err := Generate(CreateInput{Name: "broken", CommonName: "broken.example", Algorithm: "ecdsa"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	store := NewStore(root)
	rec, err := store.Create("broken", mat)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(root, "cas", rec.ID, "ca.crt")); err != nil {
		t.Fatal(err)
	}
	broken, err := store.Get(rec.ID)
	if err != nil {
		t.Fatal(err)
	}
	broken = ApplyStatus(broken, 90, 30, time.Now())
	if broken.ValidityStatus != "" || !broken.Invalid {
		t.Fatalf("missing certificate status=%q invalid=%v", broken.ValidityStatus, broken.Invalid)
	}
}

func TestImportRejectsNonCAAndInvalidDates(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	now := time.Now()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "bad"}, NotBefore: now.Add(time.Hour), NotAfter: now.Add(-time.Hour), BasicConstraintsValid: true, IsCA: false}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseImport(der, nil); err == nil {
		t.Fatal("accepted non-CA with invalid dates")
	}
}
