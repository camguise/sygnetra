package certificate

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/camguise/sygnetra/internal/ca"
	"github.com/camguise/sygnetra/internal/storage"
	"software.sslmate.com/src/go-pkcs12"
)

func TestIssueBuildsServerCertificateWithSANAndValidityCap(t *testing.T) {
	root, err := ca.Generate(ca.CreateInput{Name: "test", CommonName: "root.test", Algorithm: "ecdsa", ValidityDays: 30}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := x509.ParseCertificate(root.CertificateDER)
	if err != nil {
		t.Fatal(err)
	}
	signingKey, err := ca.ParsePrivateKey(root.PrivateKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	mat, expires, err := Issue(Input{CommonName: "app.test", CAID: "ca_test", Algorithm: "ecdsa", Curve: "P-384", ValidityDays: 365, DNSNames: []string{"*.example.test"}, IPAddresses: []string{"192.0.2.10"}}, issuer, signingKey, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(mat.CertificateDER)
	if err != nil {
		t.Fatal(err)
	}
	if cert.IsCA || !cert.BasicConstraintsValid || len(cert.ExtKeyUsage) != 1 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth {
		t.Fatal("server certificate extensions are incorrect")
	}
	if len(cert.DNSNames) != 1 || cert.DNSNames[0] != "*.example.test" || len(cert.IPAddresses) != 1 {
		t.Fatalf("SANs not preserved: %#v %#v", cert.DNSNames, cert.IPAddresses)
	}
	if !expires.Equal(issuer.NotAfter) {
		t.Fatalf("effective expiry %v, want CA expiry %v", expires, issuer.NotAfter)
	}
}

func makeImportedCert(t *testing.T, issuerDER []byte, issuerKey any, dns bool, eku []x509.ExtKeyUsage) ([]byte, []byte) {
	t.Helper()
	issuer, err := x509.ParseCertificate(issuerDER)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(now.UnixNano()), Subject: pkix.Name{CommonName: "import.test"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour), BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: eku}
	if dns {
		tmpl.DNSNames = []string{"import.test"}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, issuer, &key.PublicKey, issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return der, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
}

func TestImportSuitabilityAndKeyIntegrity(t *testing.T) {
	root, err := ca.Generate(ca.CreateInput{Name: "root", CommonName: "root.test", Algorithm: "ecdsa", ValidityDays: 365}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	issuerKey, err := ca.ParsePrivateKey(root.PrivateKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name     string
		san      bool
		eku      []x509.ExtKeyUsage
		suitable bool
	}{
		{"serverAuth and SAN", true, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, true},
		{"no SAN", false, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, false},
		{"no EKU", true, nil, false},
		{"incompatible EKU", true, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, false},
		{"any EKU", true, []x509.ExtKeyUsage{x509.ExtKeyUsageAny}, false},
		{"additional EKU", true, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			der, key := makeImportedCert(t, root.CertificateDER, issuerKey, tc.san, tc.eku)
			mat, cert, _, err := ParseImport(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), nil, "")
			if err != nil {
				t.Fatal(err)
			}
			ok, reasons := Suitability(cert)
			if ok != tc.suitable || ok == (len(reasons) > 0) {
				t.Fatalf("suitable=%v reasons=%v", ok, reasons)
			}
			if len(mat.PrivateKeyPEM) != 0 {
				t.Fatal("certificate-only import unexpectedly has a key")
			}
			if _, _, _, err = ParseImport(der, key, ""); err != nil {
				t.Fatalf("matching key rejected: %v", err)
			}
			otherDER, otherKey := makeImportedCert(t, root.CertificateDER, issuerKey, tc.san, tc.eku)
			_ = otherDER
			if _, _, _, err = ParseImport(der, otherKey, ""); err == nil {
				t.Fatal("mismatched key accepted")
			}
		})
	}
}

func TestImportFormatsAndAmbiguity(t *testing.T) {
	root, err := ca.Generate(ca.CreateInput{Name: "root", CommonName: "root.test", Algorithm: "ecdsa", ValidityDays: 365}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	key, _ := ca.ParsePrivateKey(root.PrivateKeyPEM)
	der, keyPEM := makeImportedCert(t, root.CertificateDER, key, true, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth})
	if _, _, _, err = ParseImport(der, nil, ""); err != nil {
		t.Fatalf("DER rejected: %v", err)
	}
	if _, _, _, err = ParseImport(append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), root.CertificateDER...), nil, ""); err == nil {
		t.Fatal("malformed trailing PEM accepted")
	}
	combined := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), keyPEM...)
	if _, _, _, err = ParseImport(combined, nil, ""); err == nil || !strings.Contains(err.Error(), "separate private-key field") {
		t.Fatalf("embedded key error=%v", err)
	}
	second, _ := makeImportedCert(t, root.CertificateDER, key, true, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth})
	ambiguous := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: second})...)
	if _, _, _, err = ParseImport(ambiguous, nil, ""); err == nil {
		t.Fatal("multiple leaf certificates accepted")
	}
	withIssuer := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.CertificateDER})...)
	if _, _, chain, e := ParseImport(withIssuer, nil, ""); e != nil || len(chain) != 1 {
		t.Fatalf("valid issuer chain: chain=%d err=%v", len(chain), e)
	}
	otherRoot, e := ca.Generate(ca.CreateInput{Name: "other", CommonName: "other.test", Algorithm: "ecdsa", ValidityDays: 365}, time.Now())
	if e != nil {
		t.Fatal(e)
	}
	unrelated := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: otherRoot.CertificateDER})...)
	if _, _, _, e = ParseImport(unrelated, nil, ""); e == nil {
		t.Fatal("unrelated certificate block accepted")
	}
	malformedBlock := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("bad der")})...)
	if _, _, _, err = ParseImport(malformedBlock, nil, ""); err == nil {
		t.Fatal("malformed additional certificate accepted")
	}
	if _, _, _, err = ParseImport(root.CertificateDER, nil, ""); err == nil {
		t.Fatal("CA certificate accepted as a server certificate")
	}
	p12, err := pkcs12.Encode(rand.Reader, func() any { k, _ := ca.ParsePrivateKey(keyPEM); return k }(), mustParseCert(t, der), []*x509.Certificate{mustParseCert(t, root.CertificateDER)}, "test-pass")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err = ParseImport(p12, nil, "test-pass"); err != nil {
		t.Fatalf("PKCS#12 rejected: %v", err)
	}
	if _, _, _, err = ParseImport(p12, nil, "wrong"); err == nil {
		t.Fatal("wrong PKCS#12 password accepted")
	}
	if _, _, _, err = ParseImport([]byte("not a certificate"), nil, ""); err == nil {
		t.Fatal("malformed input accepted")
	}
}

func TestVerifyIssuerRequiresIdentityAndSignature(t *testing.T) {
	root, err := ca.Generate(ca.CreateInput{Name: "root", CommonName: "root.test", Algorithm: "ecdsa", ValidityDays: 365}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	key, _ := ca.ParsePrivateKey(root.PrivateKeyPEM)
	der, _ := makeImportedCert(t, root.CertificateDER, key, true, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth})
	cert := mustParseCert(t, der)
	if err = VerifyIssuer(cert, mustParseCert(t, root.CertificateDER)); err != nil {
		t.Fatalf("correct issuer rejected: %v", err)
	}
	for _, cn := range []string{"other.test", "root.test"} {
		other, e := ca.Generate(ca.CreateInput{Name: "other", CommonName: cn, Algorithm: "ecdsa", ValidityDays: 365}, time.Now())
		if e != nil {
			t.Fatal(e)
		}
		if e = VerifyIssuer(cert, mustParseCert(t, other.CertificateDER)); e == nil {
			t.Fatalf("unrelated issuer %q accepted", cn)
		}
	}
	issuer := mustParseCert(t, root.CertificateDER)
	fake := *issuer
	fake.Subject = pkix.Name{CommonName: "forged-issuer.test"}
	fake.RawSubject = nil
	childKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	now := time.Now()
	badDER, e := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(now.UnixNano()), Subject: pkix.Name{CommonName: "name-mismatch.test"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), BasicConstraintsValid: true, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, DNSNames: []string{"name-mismatch.test"}}, &fake, &childKey.PublicKey, key)
	if e != nil {
		t.Fatal(e)
	}
	if err = VerifyIssuer(mustParseCert(t, badDER), issuer); err == nil {
		t.Fatal("valid signature with mismatched issuer identity accepted")
	}
}

func mustParseCert(t *testing.T, der []byte) *x509.Certificate {
	t.Helper()
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestIssueRejectsInvalidSANAndNoSAN(t *testing.T) {
	root, err := ca.Generate(ca.CreateInput{Name: "test", CommonName: "root.test", Algorithm: "ecdsa", ValidityDays: 30}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	issuer, _ := x509.ParseCertificate(root.CertificateDER)
	key, _ := ca.ParsePrivateKey(root.PrivateKeyPEM)
	for _, in := range []Input{{CommonName: "x", Algorithm: "ecdsa", ValidityDays: 2}, {CommonName: "x", Algorithm: "ecdsa", ValidityDays: 2, DNSNames: []string{"bad_*"}}} {
		if _, _, err := Issue(in, issuer, key, time.Now()); err == nil {
			t.Fatalf("accepted invalid input %#v", in)
		}
	}
}

func TestStoreRoundTripAndRecoveryWithoutMarker(t *testing.T) {
	root := filepath.Join(t.TempDir(), "data")
	if err := storage.Initialize(root); err != nil {
		t.Fatal(err)
	}
	caMat, err := ca.Generate(ca.CreateInput{Name: "ca", CommonName: "root.test", Algorithm: "ecdsa", ValidityDays: 365}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	caRec, err := ca.NewStore(root).Create("Test CA", caMat)
	if err != nil {
		t.Fatal(err)
	}
	issuer := caRec.Certificate
	key, _ := ca.ParsePrivateKey(caMat.PrivateKeyPEM)
	caID := caRec.ID
	mat, _, err := Issue(Input{CommonName: "app.test", CAID: caID, Algorithm: "ecdsa", ValidityDays: 30, DNSNames: []string{"app.test"}}, issuer, key, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	s := NewStore(root)
	r, err := s.Create(Metadata{CAID: caID, CommonName: "app.test", DNSNames: []string{"app.test"}}, mat)
	if err != nil {
		t.Fatal(err)
	}
	if !r.HasPrivateKey {
		t.Fatal("private key missing")
	}
	oldCert, err := s.Bytes(r.ID, "certificate.crt")
	if err != nil {
		t.Fatal(err)
	}
	oldKey, err := s.Bytes(r.ID, "private.key")
	if err != nil {
		t.Fatal(err)
	}
	metaPath := filepath.Join(root, "certificates", r.ID, "metadata.json")
	oldMeta, err := os.ReadFile(metaPath)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Replace(r.ID, Metadata{ID: r.ID, CAID: caID, CommonName: "app.test"}, Material{CertificateDER: r.Certificate.Raw, PrivateKeyPEM: []byte("not a private key")}); err == nil {
		t.Fatal("accepted mismatched replacement key")
	}
	stillOld, err := s.Bytes(r.ID, "certificate.crt")
	if err != nil || string(stillOld) != string(oldCert) {
		t.Fatal("failed replacement modified the existing certificate")
	}
	stillKey, err := s.Bytes(r.ID, "private.key")
	if err != nil || string(stillKey) != string(oldKey) {
		t.Fatal("failed replacement modified the existing key")
	}
	stillMeta, err := os.ReadFile(metaPath)
	if err != nil || string(stillMeta) != string(oldMeta) {
		t.Fatal("failed replacement modified existing metadata")
	}
	stage := filepath.Join(root, "certificates", r.ID, ".replacement")
	if err := os.Mkdir(stage, 0700); err != nil {
		t.Fatal(err)
	}
	if err := s.Recover(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(stage); !os.IsNotExist(err) {
		t.Fatal("uncommitted stage was not removed")
	}
	if err = s.Replace(r.ID, Metadata{ID: r.ID, CAID: caID, CommonName: "app.test"}, Material{CertificateDER: r.Certificate.Raw}); err != nil {
		t.Fatalf("replacement without key: %v", err)
	}
	if got, e := s.Get(r.ID); e != nil || got.HasPrivateKey {
		t.Fatalf("replacement did not remove key: hasKey=%v err=%v", got.HasPrivateKey, e)
	}
	if err = s.Delete(r.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Get(r.ID); err == nil {
		t.Fatal("deleted certificate remained accessible")
	}
}

func TestRecoveryRollsForwardInterruptedReplacementAndIsIdempotent(t *testing.T) {
	root := filepath.Join(t.TempDir(), "data")
	if err := storage.Initialize(root); err != nil {
		t.Fatal(err)
	}
	caMat, err := ca.Generate(ca.CreateInput{Name: "ca", CommonName: "root.test", Algorithm: "ecdsa", ValidityDays: 365}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	caRec, err := ca.NewStore(root).Create("Test CA", caMat)
	if err != nil {
		t.Fatal(err)
	}
	issuer := caRec.Certificate
	signingKey, _ := ca.ParsePrivateKey(caMat.PrivateKeyPEM)
	caID := caRec.ID
	old, _, err := Issue(Input{CommonName: "app.test", CAID: caID, Algorithm: "ecdsa", Curve: "P-384", ValidityDays: 30, DNSNames: []string{"old.test"}}, issuer, signingKey, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	s := NewStore(root)
	rec, err := s.Create(Metadata{CAID: caID, CommonName: "app.test", DNSNames: []string{"old.test"}}, old)
	if err != nil {
		t.Fatal(err)
	}
	newMat, _, err := Issue(Input{CommonName: "app.test", CAID: caID, Algorithm: "ecdsa", Curve: "P-384", ValidityDays: 30, DNSNames: []string{"new.test"}}, issuer, signingKey, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	meta := Metadata{ID: rec.ID, CAID: caID, CommonName: "app.test", DNSNames: []string{"new.test"}}
	dir := filepath.Join(root, "certificates", rec.ID)
	stage := filepath.Join(dir, ".replacement")
	if err = os.Mkdir(stage, 0700); err != nil {
		t.Fatal(err)
	}
	newCert, _ := x509.ParseCertificate(newMat.CertificateDER)
	if err = write(filepath.Join(stage, "certificate.new"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: newCert.Raw}), 0644); err != nil {
		t.Fatal(err)
	}
	if err = write(filepath.Join(stage, "key.new"), newMat.PrivateKeyPEM, 0600); err != nil {
		t.Fatal(err)
	}
	if err = storage.WriteJSON(filepath.Join(stage, "metadata.new"), meta); err != nil {
		t.Fatal(err)
	}
	if err = storage.WriteJSON(filepath.Join(stage, "commit.json"), struct {
		ID     string `json:"id"`
		HasKey bool   `json:"has_key"`
	}{rec.ID, true}); err != nil {
		t.Fatal(err)
	}
	if err = os.Rename(filepath.Join(stage, "certificate.new"), filepath.Join(dir, "certificate.crt")); err != nil {
		t.Fatal(err)
	}
	if err = s.Recover(); err != nil {
		t.Fatal(err)
	}
	if err = s.Recover(); err != nil {
		t.Fatalf("second recovery: %v", err)
	}
	got, err := s.Get(rec.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.DNSNames) != 1 || got.DNSNames[0] != "new.test" || !got.HasPrivateKey {
		t.Fatalf("recovery did not roll forward: %#v", got)
	}
	noKeyMaterial, _, err := Issue(Input{CommonName: "app.test", CAID: caID, Algorithm: "ecdsa", Curve: "P-384", ValidityDays: 30, DNSNames: []string{"keyless.test"}}, issuer, signingKey, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	stage = filepath.Join(dir, ".replacement")
	if err = os.Mkdir(stage, 0700); err != nil {
		t.Fatal(err)
	}
	newNoKeyCert, _ := x509.ParseCertificate(noKeyMaterial.CertificateDER)
	if err = write(filepath.Join(stage, "certificate.new"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: newNoKeyCert.Raw}), 0644); err != nil {
		t.Fatal(err)
	}
	if err = storage.WriteJSON(filepath.Join(stage, "metadata.new"), Metadata{ID: rec.ID, CAID: caID, CommonName: "app.test", DNSNames: []string{"keyless.test"}}); err != nil {
		t.Fatal(err)
	}
	if err = storage.WriteJSON(filepath.Join(stage, "commit.json"), struct {
		ID     string `json:"id"`
		HasKey bool   `json:"has_key"`
	}{rec.ID, false}); err != nil {
		t.Fatal(err)
	}
	if err = os.Rename(filepath.Join(stage, "certificate.new"), filepath.Join(dir, "certificate.crt")); err != nil {
		t.Fatal(err)
	}
	if err = s.Recover(); err != nil {
		t.Fatalf("recover no-key replacement: %v", err)
	}
	if err = s.Recover(); err != nil {
		t.Fatalf("repeat no-key recovery: %v", err)
	}
	got, err = s.Get(rec.ID)
	if err != nil || got.HasPrivateKey || len(got.DNSNames) != 1 || got.DNSNames[0] != "keyless.test" {
		t.Fatalf("no-key recovery mismatch: %#v err=%v", got, err)
	}
}
