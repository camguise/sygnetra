package httpapp

import (
	"bytes"
	"encoding/pem"
	"io"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/camguise/sygnetra/internal/ca"
	"github.com/camguise/sygnetra/internal/config"
	"github.com/camguise/sygnetra/internal/storage"
)

func TestCAManagementPagesAndActions(t *testing.T) {
	root := t.TempDir()
	if err := storage.Initialize(root); err != nil {
		t.Fatal(err)
	}
	handler := NewHandler(slog.New(slog.NewTextHandler(io.Discard, nil)), root, config.DefaultSettings())
	get := httptest.NewRecorder()
	handler.ServeHTTP(get, httptest.NewRequest(http.MethodGet, "/cas/new", nil))
	if get.Code != http.StatusOK || !strings.Contains(get.Body.String(), "Create a root CA") {
		t.Fatalf("new page: status=%d body=%s", get.Code, get.Body.String())
	}
	var csrf string
	for _, c := range get.Result().Cookies() {
		if c.Name == "sygnetra_csrf" {
			csrf = c.Value
		}
	}
	if csrf == "" {
		t.Fatal("GET did not set CSRF cookie")
	}
	form := url.Values{"csrf_token": {csrf}, "name": {"Example root"}, "common_name": {"example.test"}, "algorithm": {"ecdsa"}, "validity_days": {"3650"}}
	req := httptest.NewRequest(http.MethodPost, "/cas/create", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "http://"+req.Host)
	req.AddCookie(&http.Cookie{Name: "sygnetra_csrf", Value: csrf})
	post := httptest.NewRecorder()
	handler.ServeHTTP(post, req)
	if post.Code != http.StatusSeeOther {
		t.Fatalf("create status=%d body=%s", post.Code, post.Body.String())
	}
	id := strings.TrimPrefix(post.Header().Get("Location"), "/cas/")
	if !strings.HasPrefix(id, "ca_") {
		t.Fatalf("redirect location=%q", post.Header().Get("Location"))
	}
	detail := httptest.NewRecorder()
	handler.ServeHTTP(detail, httptest.NewRequest(http.MethodGet, "/cas/"+id, nil))
	if detail.Code != http.StatusOK || !strings.Contains(detail.Body.String(), "Eligible to issue") {
		t.Fatalf("detail status=%d body=%s", detail.Code, detail.Body.String())
	}
	down := httptest.NewRecorder()
	handler.ServeHTTP(down, httptest.NewRequest(http.MethodGet, "/cas/"+id+"/download", nil))
	if down.Code != http.StatusOK || !strings.Contains(down.Body.String(), "BEGIN CERTIFICATE") {
		t.Fatalf("download status=%d", down.Code)
	}
	withoutCSRF := httptest.NewRecorder()
	noToken := httptest.NewRequest(http.MethodPost, "/cas/"+id+"/issuance", strings.NewReader("enabled=false"))
	noToken.AddCookie(&http.Cookie{Name: "sygnetra_csrf", Value: csrf})
	noToken.Header.Set("Origin", "http://"+noToken.Host)
	handler.ServeHTTP(withoutCSRF, noToken)
	if withoutCSRF.Code != http.StatusForbidden {
		t.Fatalf("state change without token status=%d", withoutCSRF.Code)
	}
	crossOrigin := httptest.NewRecorder()
	badOrigin := httptest.NewRequest(http.MethodPost, "/cas/"+id+"/issuance", strings.NewReader("enabled=false"))
	badOrigin.AddCookie(&http.Cookie{Name: "sygnetra_csrf", Value: csrf})
	badOrigin.Header.Set("Origin", "https://attacker.invalid")
	handler.ServeHTTP(crossOrigin, badOrigin)
	if crossOrigin.Code != http.StatusForbidden {
		t.Fatalf("cross-origin state change status=%d", crossOrigin.Code)
	}
}

func TestCombinedPEMImportWorkflow(t *testing.T) {
	root := t.TempDir()
	if err := storage.Initialize(root); err != nil {
		t.Fatal(err)
	}
	handler := NewHandler(slog.New(slog.NewTextHandler(io.Discard, nil)), root, config.DefaultSettings())
	material, err := ca.Generate(ca.CreateInput{Name: "source", CommonName: "import-ui.test", Algorithm: "ecdsa"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	// Use the generated PEM key and certificate encodings in one import file.
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: material.CertificateDER})
	combined := append(certPEM, material.PrivateKeyPEM...)
	body := &bytes.Buffer{}
	form := multipart.NewWriter(body)
	if err := form.WriteField("csrf_token", "review-token"); err != nil {
		t.Fatal(err)
	}
	if err := form.WriteField("name", "Imported from UI"); err != nil {
		t.Fatal(err)
	}
	file, err := form.CreateFormFile("combined_pem", "root.pem")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.Write(combined); err != nil {
		t.Fatal(err)
	}
	if err := form.Close(); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/cas/import", body)
	req.Header.Set("Content-Type", form.FormDataContentType())
	req.Header.Set("Origin", "http://"+req.Host)
	req.AddCookie(&http.Cookie{Name: "sygnetra_csrf", Value: "review-token"})
	resp := httptest.NewRecorder()
	handler.ServeHTTP(resp, req)
	if resp.Code != http.StatusSeeOther {
		t.Fatalf("import status=%d body=%s", resp.Code, resp.Body.String())
	}
	id := strings.TrimPrefix(resp.Header().Get("Location"), "/cas/")
	detail := httptest.NewRecorder()
	handler.ServeHTTP(detail, httptest.NewRequest(http.MethodGet, "/cas/"+id, nil))
	if detail.Code != http.StatusOK || !strings.Contains(detail.Body.String(), "Imported from UI") || !strings.Contains(detail.Body.String(), "Eligible to issue") {
		t.Fatalf("import detail status=%d body=%s", detail.Code, detail.Body.String())
	}
}
