package certificate

import (
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/camguise/sygnetra/internal/ca"
	"github.com/camguise/sygnetra/internal/identity"
	"github.com/camguise/sygnetra/internal/storage"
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
	issuer, _ := x509.ParseCertificate(caMat.CertificateDER)
	key, _ := ca.ParsePrivateKey(caMat.PrivateKeyPEM)
	caID, err := identity.Generate(identity.CA)
	if err != nil {
		t.Fatal(err)
	}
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
	if err = s.Replace(r.ID, Metadata{ID: r.ID, CAID: caID, CommonName: "app.test"}, Material{CertificateDER: r.Certificate.Raw, PrivateKeyPEM: []byte("not a private key")}); err == nil {
		t.Fatal("accepted mismatched replacement key")
	}
	stillOld, err := s.Bytes(r.ID, "certificate.crt")
	if err != nil || string(stillOld) != string(oldCert) {
		t.Fatal("failed replacement modified the existing certificate")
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
	issuer, _ := x509.ParseCertificate(caMat.CertificateDER)
	signingKey, _ := ca.ParsePrivateKey(caMat.PrivateKeyPEM)
	caID, _ := identity.Generate(identity.CA)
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
}
