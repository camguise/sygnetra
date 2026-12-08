package ca

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"
	"unicode"
)

type CreateInput struct {
	Name, CommonName, Organization, OrganizationalUnit string
	Country, Province, Locality, Algorithm             string
	ValidityDays                                       int
}

type Material struct {
	CertificateDER []byte
	PrivateKeyPEM  []byte
}

func Generate(input CreateInput, now time.Time) (Material, error) {
	input.Name = strings.TrimSpace(input.Name)
	input.CommonName = strings.TrimSpace(input.CommonName)
	if input.Name == "" || input.CommonName == "" {
		return Material{}, errors.New("friendly name and common name are required")
	}
	if len(input.Name) > 120 || len(input.CommonName) > 64 || len(input.Organization) > 64 || len(input.OrganizationalUnit) > 64 || len(input.Country) > 2 || len(input.Province) > 64 || len(input.Locality) > 64 {
		return Material{}, errors.New("CA name or subject field exceeds its maximum length")
	}
	for _, value := range []string{input.Name, input.CommonName, input.Organization, input.OrganizationalUnit, input.Country, input.Province, input.Locality} {
		if strings.IndexFunc(value, unicode.IsControl) >= 0 {
			return Material{}, errors.New("CA fields must not contain control characters")
		}
	}
	if input.Country != "" && (len(input.Country) != 2 || !asciiLetter(input.Country[0]) || !asciiLetter(input.Country[1])) {
		return Material{}, errors.New("country must be a two-letter code")
	}
	if input.ValidityDays == 0 {
		input.ValidityDays = 3650
	}
	if input.ValidityDays < 1 || input.ValidityDays > 36500 {
		return Material{}, errors.New("validity must be between 1 and 36500 days")
	}
	var key any
	switch strings.ToLower(strings.TrimSpace(input.Algorithm)) {
	case "", "rsa":
		k, err := rsa.GenerateKey(rand.Reader, 4096)
		if err != nil {
			return Material{}, fmt.Errorf("generate RSA CA key: %w", err)
		}
		key = k
	case "ecdsa":
		k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			return Material{}, fmt.Errorf("generate ECDSA CA key: %w", err)
		}
		key = k
	default:
		return Material{}, errors.New("key algorithm must be RSA or ECDSA")
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 159))
	if err != nil {
		return Material{}, fmt.Errorf("generate CA serial: %w", err)
	}
	if serial.Sign() == 0 {
		serial.SetInt64(1)
	}
	keyUsage := x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	tmpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: input.CommonName, Organization: values(input.Organization), OrganizationalUnit: values(input.OrganizationalUnit), Country: values(input.Country), Province: values(input.Province), Locality: values(input.Locality)}, NotBefore: now.UTC().Add(-5 * time.Minute), NotAfter: now.UTC().Add(time.Duration(input.ValidityDays) * 24 * time.Hour), IsCA: true, BasicConstraintsValid: true, MaxPathLen: 0, MaxPathLenZero: true, KeyUsage: keyUsage, SubjectKeyId: make([]byte, 20)}
	if _, err := rand.Read(tmpl.SubjectKeyId); err != nil {
		return Material{}, fmt.Errorf("generate subject key identifier: %w", err)
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, publicKey(key), key)
	if err != nil {
		return Material{}, fmt.Errorf("create CA certificate: %w", err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return Material{}, fmt.Errorf("marshal CA key: %w", err)
	}
	return Material{CertificateDER: der, PrivateKeyPEM: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})}, nil
}

func asciiLetter(c byte) bool { return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' }

func values(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	return []string{strings.TrimSpace(s)}
}
func publicKey(key any) any {
	switch k := key.(type) {
	case *rsa.PrivateKey:
		return &k.PublicKey
	case *ecdsa.PrivateKey:
		return &k.PublicKey
	}
	return nil
}

func ParseCertificate(data []byte) (*x509.Certificate, error) {
	trim := strings.TrimSpace(string(data))
	if strings.HasPrefix(trim, "-----BEGIN") {
		block, rest := pem.Decode([]byte(trim))
		if block == nil || block.Type != "CERTIFICATE" {
			return nil, errors.New("PEM must contain a certificate")
		}
		for len(strings.TrimSpace(string(rest))) > 0 {
			b, _ := pem.Decode(rest)
			if b == nil {
				return nil, errors.New("invalid trailing PEM data")
			}
			if b.Type == "CERTIFICATE" {
				return nil, errors.New("exactly one CA certificate is required")
			}
			if b.Type == "PRIVATE KEY" || b.Type == "RSA PRIVATE KEY" || b.Type == "EC PRIVATE KEY" || b.Type == "ENCRYPTED PRIVATE KEY" {
				return nil, errors.New("CA certificate upload contains a private key; upload it in the separate private-key field")
			}
			return nil, fmt.Errorf("unsupported PEM block %q in CA certificate upload", b.Type)
		}
		data = block.Bytes
	}
	cert, err := x509.ParseCertificate(data)
	if err != nil {
		return nil, fmt.Errorf("parse CA certificate: %w", err)
	}
	return cert, nil
}

func ParseImport(certData, keyData []byte) (Material, error) {
	cert, err := ParseCertificate(certData)
	if err != nil {
		return Material{}, err
	}
	if err := ValidateCertificate(cert); err != nil {
		return Material{}, err
	}
	if !cert.NotAfter.After(cert.NotBefore) {
		return Material{}, errors.New("CA certificate has invalid validity dates")
	}
	material := Material{CertificateDER: append([]byte(nil), cert.Raw...)}
	if len(keyData) == 0 {
		return material, nil
	}
	key, err := ParsePrivateKey(keyData)
	if err != nil {
		return Material{}, err
	}
	if !publicKeysMatch(cert.PublicKey, publicKey(key)) {
		return Material{}, errors.New("CA private key does not match certificate")
	}
	encoded, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return Material{}, fmt.Errorf("marshal imported CA key: %w", err)
	}
	material.PrivateKeyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: encoded})
	return material, nil
}

func ParseCombinedPEM(data []byte) ([]byte, []byte, error) {
	var cert, key []byte
	for len(strings.TrimSpace(string(data))) > 0 {
		data = bytes.TrimSpace(data)
		if !bytes.HasPrefix(data, []byte("-----BEGIN ")) {
			return nil, nil, errors.New("invalid combined PEM data")
		}
		block, rest := pem.Decode(data)
		if block == nil {
			return nil, nil, errors.New("invalid combined PEM data")
		}
		data = rest
		switch block.Type {
		case "CERTIFICATE":
			if cert != nil {
				return nil, nil, errors.New("combined PEM contains multiple certificates")
			}
			cert = pem.EncodeToMemory(block)
		case "PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY", "ENCRYPTED PRIVATE KEY":
			if key != nil {
				return nil, nil, errors.New("combined PEM contains multiple private keys")
			}
			key = pem.EncodeToMemory(block)
		default:
			return nil, nil, fmt.Errorf("unsupported PEM block %q in combined CA import", block.Type)
		}
	}
	if cert == nil {
		return nil, nil, errors.New("combined PEM has no certificate")
	}
	return cert, key, nil
}

func ParsePrivateKey(data []byte) (any, error) {
	data = bytes.TrimSpace(data)
	if !bytes.HasPrefix(data, []byte("-----BEGIN ")) {
		return nil, errors.New("private key must be PEM encoded")
	}
	block, rest := pem.Decode(data)
	if block == nil {
		return nil, errors.New("private key must be PEM encoded")
	}
	if block.Type == "ENCRYPTED PRIVATE KEY" || x509.IsEncryptedPEMBlock(block) {
		return nil, errors.New("encrypted PEM private keys are not supported; provide an unencrypted key")
	}
	if len(strings.TrimSpace(string(rest))) != 0 {
		return nil, errors.New("private key PEM must contain exactly one key")
	}
	var key any
	var err error
	switch block.Type {
	case "PRIVATE KEY":
		key, err = x509.ParsePKCS8PrivateKey(block.Bytes)
	case "RSA PRIVATE KEY":
		key, err = x509.ParsePKCS1PrivateKey(block.Bytes)
	case "EC PRIVATE KEY":
		key, err = x509.ParseECPrivateKey(block.Bytes)
	default:
		return nil, errors.New("unsupported private key PEM type")
	}
	if err != nil {
		return nil, errors.New("invalid private key")
	}
	switch k := key.(type) {
	case *rsa.PrivateKey:
		if k.N.BitLen() < 2048 {
			return nil, errors.New("RSA CA keys must be at least 2048 bits")
		}
		if err := k.Validate(); err != nil {
			return nil, errors.New("invalid RSA private key")
		}
	case *ecdsa.PrivateKey:
		if k.Curve != elliptic.P256() && k.Curve != elliptic.P384() && k.Curve != elliptic.P521() {
			return nil, errors.New("unsupported ECDSA curve")
		}
	default:
		return nil, errors.New("unsupported private key algorithm")
	}
	return key, nil
}

func ValidateCertificate(cert *x509.Certificate) error {
	if cert == nil {
		return errors.New("CA certificate is required")
	}
	if !cert.BasicConstraintsValid || !cert.IsCA {
		return errors.New("certificate is not a valid CA")
	}
	if cert.KeyUsage&x509.KeyUsageCertSign == 0 {
		return errors.New("CA certificate lacks keyCertSign usage")
	}
	if string(cert.RawIssuer) != string(cert.RawSubject) {
		return errors.New("CA certificate is not self-issued")
	}
	if err := cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature); err != nil {
		return errors.New("CA certificate is not self-signed")
	}
	switch key := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		if key.N.BitLen() < 2048 {
			return errors.New("RSA CA keys must be at least 2048 bits")
		}
	case *ecdsa.PublicKey:
		if key.Curve != elliptic.P256() && key.Curve != elliptic.P384() && key.Curve != elliptic.P521() {
			return errors.New("unsupported ECDSA curve")
		}
	default:
		return errors.New("unsupported CA public key algorithm")
	}
	return nil
}

func publicKeysMatch(a, b any) bool {
	first, e1 := x509.MarshalPKIXPublicKey(a)
	second, e2 := x509.MarshalPKIXPublicKey(b)
	return e1 == nil && e2 == nil && string(first) == string(second)
}
