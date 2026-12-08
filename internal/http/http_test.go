package httpapp

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/camguise/sygnetra/internal/ca"
	"github.com/camguise/sygnetra/internal/certificate"
	"github.com/camguise/sygnetra/internal/config"
	"github.com/camguise/sygnetra/internal/storage"
	tpl "github.com/camguise/sygnetra/internal/template"
	"github.com/camguise/sygnetra/internal/user"
)

func TestIssueReissueAndPKCS12ImportExport(t *testing.T) {
	root := t.TempDir()
	if err := storage.Initialize(root); err != nil {
		t.Fatal(err)
	}
	mat, err := ca.Generate(ca.CreateInput{Name: "Test root", CommonName: "root.test", Algorithm: "ecdsa", ValidityDays: 365}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := ca.NewStore(root).Create("Test root", mat)
	if err != nil {
		t.Fatal(err)
	}
	h := NewHandler(slog.New(slog.NewTextHandler(io.Discard, nil)), root, config.DefaultSettings())
	get := httptest.NewRecorder()
	h.ServeHTTP(get, httptest.NewRequest(http.MethodGet, "/certificates/new", nil))
	csrf := ""
	for _, c := range get.Result().Cookies() {
		if c.Name == "sygnetra_csrf" {
			csrf = c.Value
		}
	}
	if get.Code != 200 || csrf == "" {
		t.Fatalf("issue form status=%d", get.Code)
	}
	if !strings.Contains(get.Body.String(), `id="issue-ecdsa-settings" hidden`) || !strings.Contains(get.Body.String(), `class="input input-bordered w-full"`) {
		t.Fatal("issue form did not render the selected algorithm controls or aligned inputs")
	}
	templates, err := tpl.NewStore(root).List()
	if err != nil || len(templates) == 0 {
		t.Fatalf("default template missing: %v", err)
	}
	values := url.Values{"csrf_token": {csrf}, "template_id": {templates[0].ID}, "ca_id": {issuer.ID}, "common_name": {"app.test"}, "organization": {"Example"}, "algorithm": {"ecdsa"}, "curve": {"P-384"}, "validity_days": {"30"}, "dns_name": {"app.test\n*.example.test"}, "ip_address": {"192.0.2.2"}}
	post := func(path string, v url.Values) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(v.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", "http://"+req.Host)
		req.AddCookie(&http.Cookie{Name: "sygnetra_csrf", Value: csrf})
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	created := post("/certificates/create", values)
	if created.Code != http.StatusSeeOther {
		t.Fatalf("issue status=%d body=%s", created.Code, created.Body.String())
	}
	id := strings.TrimPrefix(created.Header().Get("Location"), "/certificates/")
	caDetail := httptest.NewRecorder()
	h.ServeHTTP(caDetail, httptest.NewRequest(http.MethodGet, "/cas/"+issuer.ID, nil))
	if caDetail.Code != http.StatusOK || !strings.Contains(caDetail.Body.String(), "app.test") {
		t.Fatalf("CA detail did not show associated certificate: status=%d body=%s", caDetail.Code, caDetail.Body.String())
	}
	detail := httptest.NewRecorder()
	h.ServeHTTP(detail, httptest.NewRequest(http.MethodGet, "/certificates/"+id, nil))
	if detail.Code != 200 || !strings.Contains(detail.Body.String(), "*.example.test") {
		t.Fatalf("detail status=%d body=%s", detail.Code, detail.Body.String())
	}
	list := httptest.NewRecorder()
	h.ServeHTTP(list, httptest.NewRequest(http.MethodGet, "/certificates", nil))
	if list.Code != 200 || !strings.Contains(list.Body.String(), "card card-border") || strings.Contains(list.Body.String(), "<table class=\"table\"") {
		t.Fatalf("certificate card list status=%d body=%s", list.Code, list.Body.String())
	}
	reissueGet := httptest.NewRecorder()
	h.ServeHTTP(reissueGet, httptest.NewRequest(http.MethodGet, "/certificates/"+id+"/reissue", nil))
	if reissueGet.Code != 200 || !strings.Contains(reissueGet.Body.String(), "Reuse existing private key") {
		t.Fatalf("reissue form status=%d body=%s", reissueGet.Code, reissueGet.Body.String())
	}
	keyBeforeReuse, err := certificate.NewStore(root).Bytes(id, "private.key")
	if err != nil {
		t.Fatal(err)
	}
	values.Set("reuse_key", "true")
	reissued := post("/certificates/"+id+"/reissue", values)
	if reissued.Code != http.StatusSeeOther {
		t.Fatalf("reissue status=%d body=%s", reissued.Code, reissued.Body.String())
	}
	if reissued.Header().Get("Location") != "/certificates/"+id {
		t.Fatalf("reissue changed resource URL: %s", reissued.Header().Get("Location"))
	}
	keyAfterReuse, err := certificate.NewStore(root).Bytes(id, "private.key")
	if err != nil || !bytes.Equal(keyBeforeReuse, keyAfterReuse) {
		t.Fatalf("explicit key reuse did not preserve key: %v", err)
	}
	exportForm := url.Values{"csrf_token": {csrf}, "password": {"strong-test-password"}}
	bundle := post("/certificates/"+id+"/download/p12", exportForm)
	if bundle.Code != 200 || len(bundle.Body.Bytes()) == 0 {
		t.Fatalf("PKCS#12 export status=%d body=%s", bundle.Code, bundle.Body.String())
	}
	body := &bytes.Buffer{}
	mw := multipart.NewWriter(body)
	_ = mw.WriteField("csrf_token", csrf)
	_ = mw.WriteField("password", "strong-test-password")
	_ = mw.WriteField("ca_id", issuer.ID)
	file, _ := mw.CreateFormFile("certificate", "bundle.p12")
	_, _ = file.Write(bundle.Body.Bytes())
	_ = mw.Close()
	req := httptest.NewRequest(http.MethodPost, "/certificates/import", body)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("Origin", "http://"+req.Host)
	req.AddCookie(&http.Cookie{Name: "sygnetra_csrf", Value: csrf})
	imported := httptest.NewRecorder()
	h.ServeHTTP(imported, req)
	if imported.Code != http.StatusSeeOther {
		t.Fatalf("PKCS#12 import status=%d body=%s", imported.Code, imported.Body.String())
	}
}

func TestInspectionOnlyCertificateBoundaries(t *testing.T) {
	root := t.TempDir()
	if err := storage.Initialize(root); err != nil {
		t.Fatal(err)
	}
	caMat, err := ca.Generate(ca.CreateInput{Name: "Issuer", CommonName: "issuer.test", Algorithm: "ecdsa", ValidityDays: 365}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := ca.NewStore(root).Create("Issuer", caMat)
	if err != nil {
		t.Fatal(err)
	}
	issuerKey, _ := ca.ParsePrivateKey(caMat.PrivateKeyPEM)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(now.UnixNano()), Subject: pkix.Name{CommonName: "inspection.test"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(24 * time.Hour), BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature}, issuer.Certificate, &key.PublicKey, issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	rec, err := certificate.NewStore(root).Create(certificate.Metadata{CAID: issuer.ID, CommonName: "inspection.test", Chain: [][]byte{issuer.Certificate.Raw}}, certificate.Material{CertificateDER: der, PrivateKeyPEM: keyPEM})
	if err != nil {
		t.Fatal(err)
	}
	if rec.Suitable || len(rec.SuitabilityReasons) != 2 {
		t.Fatalf("suitability=%v reasons=%v", rec.Suitable, rec.SuitabilityReasons)
	}
	h := NewHandler(slog.New(slog.NewTextHandler(io.Discard, nil)), root, config.DefaultSettings())
	get := func(path string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		return w
	}
	detail := get("/certificates/" + rec.ID)
	if detail.Code != 200 || !strings.Contains(detail.Body.String(), "Inspection only") || !strings.Contains(detail.Body.String(), "serverAuth") {
		t.Fatalf("detail status=%d body=%s", detail.Code, detail.Body.String())
	}
	list := get("/certificates")
	if list.Code != 200 || !strings.Contains(list.Body.String(), "Inspection only") || !strings.Contains(list.Body.String(), "Subject Alternative Name") {
		t.Fatalf("inspection certificate missing from list: status=%d body=%s", list.Code, list.Body.String())
	}
	for _, kind := range []string{"certificate", "chain"} {
		w := get("/certificates/" + rec.ID + "/download/" + kind)
		if w.Code != 200 {
			t.Fatalf("public %s download status=%d", kind, w.Code)
		}
	}
	for _, kind := range []string{"key", "combined"} {
		w := get("/certificates/" + rec.ID + "/download/" + kind)
		if w.Code != http.StatusForbidden {
			t.Fatalf("inspection %s download status=%d", kind, w.Code)
		}
	}
	page := get("/certificates/new")
	var csrf string
	for _, c := range page.Result().Cookies() {
		if c.Name == "sygnetra_csrf" {
			csrf = c.Value
		}
	}
	form := url.Values{"csrf_token": {csrf}, "password": {"test-pass"}}
	req := httptest.NewRequest(http.MethodPost, "/certificates/"+rec.ID+"/download/p12", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "http://"+req.Host)
	req.AddCookie(&http.Cookie{Name: "sygnetra_csrf", Value: csrf})
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code == 200 {
		t.Fatal("PKCS#12 export allowed for inspection-only certificate")
	}
	oldKey, err := certificate.NewStore(root).Bytes(rec.ID, "private.key")
	if err != nil {
		t.Fatal(err)
	}
	templates, err := tpl.NewStore(root).List()
	if err != nil || len(templates) == 0 {
		t.Fatalf("default template missing: %v", err)
	}
	reissueValues := url.Values{"csrf_token": {csrf}, "template_id": {templates[0].ID}, "ca_id": {issuer.ID}, "common_name": {"inspection.test"}, "algorithm": {"ecdsa"}, "curve": {"P-256"}, "validity_days": {"30"}, "dns_name": {"inspection.test"}}
	reissueReq := httptest.NewRequest(http.MethodPost, "/certificates/"+rec.ID+"/reissue", strings.NewReader(reissueValues.Encode()))
	reissueReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reissueReq.Header.Set("Origin", "http://"+reissueReq.Host)
	reissueReq.AddCookie(&http.Cookie{Name: "sygnetra_csrf", Value: csrf})
	reissueResp := httptest.NewRecorder()
	h.ServeHTTP(reissueResp, reissueReq)
	if reissueResp.Code != http.StatusSeeOther {
		t.Fatalf("inspection certificate reissue status=%d body=%s", reissueResp.Code, reissueResp.Body.String())
	}
	updated, err := certificate.NewStore(root).Get(rec.ID)
	if err != nil || !updated.Suitable {
		t.Fatalf("reissued certificate unsuitable: suitable=%v reasons=%v err=%v", updated.Suitable, updated.SuitabilityReasons, err)
	}
	newKey, err := certificate.NewStore(root).Bytes(rec.ID, "private.key")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(oldKey, newKey) {
		t.Fatal("reissue reused the existing key without an explicit request")
	}
}

func TestOperatorCertificateImportUsesExistingCAButCannotCreateOne(t *testing.T) {
	root := t.TempDir()
	if err := storage.Initialize(root); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	caStore := ca.NewStore(root)
	caMaterial, err := ca.Generate(ca.CreateInput{Name: "Issuer", CommonName: "issuer.test", Algorithm: "ecdsa", ValidityDays: 365}, now)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := caStore.Create("Issuer", caMaterial)
	if err != nil {
		t.Fatal(err)
	}
	signingKey, err := caStore.SigningKey(issuer.ID)
	if err != nil {
		t.Fatal(err)
	}
	serverMaterial, _, err := certificate.Issue(certificate.Input{CommonName: "service.test", Algorithm: "ecdsa", Curve: "P-256", ValidityDays: 30, DNSNames: []string{"service.test"}}, issuer.Certificate, signingKey, now)
	if err != nil {
		t.Fatal(err)
	}
	users := user.NewStore(root)
	record, err := users.Create("operator@example.com", user.Operator)
	if err != nil {
		t.Fatal(err)
	}
	record, err = users.Authenticate("issuer", "operator", record.Email)
	if err != nil {
		t.Fatal(err)
	}
	sessionID, csrf := "operator-session", "operator-csrf"
	key := sha256.Sum256([]byte(sessionID))
	o := &oidcAuth{cfg: config.Config{OIDCRedirect: "https://sygnetra.example/auth/callback"}, users: users, logger: slog.New(slog.NewTextHandler(io.Discard, nil)), sessions: map[[32]byte]session{key: {User: record, CSRF: csrf, Expires: now.Add(time.Hour)}}}
	h := newHandler(o.logger, root, config.DefaultSettings(), o)
	post := func(withCA bool) *httptest.ResponseRecorder {
		body := &bytes.Buffer{}
		form := multipart.NewWriter(body)
		_ = form.WriteField("csrf_token", csrf)
		if !withCA {
			_ = form.WriteField("ca_id", issuer.ID)
		}
		certFile, _ := form.CreateFormFile("certificate", "server.pem")
		_, _ = certFile.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: serverMaterial.CertificateDER}))
		keyFile, _ := form.CreateFormFile("private_key", "server-key.pem")
		_, _ = keyFile.Write(serverMaterial.PrivateKeyPEM)
		if withCA {
			caFile, _ := form.CreateFormFile("issuing_ca", "issuer.pem")
			_, _ = caFile.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caMaterial.CertificateDER}))
		}
		_ = form.Close()
		r := httptest.NewRequest(http.MethodPost, "/certificates/import", body)
		r.Header.Set("Content-Type", form.FormDataContentType())
		r.Header.Set("Origin", "http://"+r.Host)
		r.AddCookie(&http.Cookie{Name: sessionCookie, Value: sessionID})
		r.AddCookie(&http.Cookie{Name: "sygnetra_csrf", Value: "csrf-cookie"})
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	if got := post(false); got.Code != http.StatusSeeOther {
		t.Fatalf("existing CA import status=%d body=%s", got.Code, got.Body.String())
	}
	if got := post(true); got.Code != http.StatusForbidden {
		t.Fatalf("CA creation through certificate import status=%d body=%s", got.Code, got.Body.String())
	}
	items, err := caStore.List()
	if err != nil || len(items) != 1 {
		t.Fatalf("operator created a CA: count=%d err=%v", len(items), err)
	}
}

func TestHealthEndpointReturnsMinimalResponse(t *testing.T) {
	root := t.TempDir()
	if err := storage.Initialize(root); err != nil {
		t.Fatal(err)
	}
	h := NewHandler(slog.New(slog.NewTextHandler(io.Discard, nil)), root, config.DefaultSettings())
	recorder := httptest.NewRecorder()
	h.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if recorder.Code != http.StatusOK || recorder.Body.String() != "ok\n" {
		t.Fatalf("health response status=%d body=%q", recorder.Code, recorder.Body.String())
	}
}

func TestTemplateDefaultCreateChangeAndDelete(t *testing.T) {
	root := t.TempDir()
	if err := storage.Initialize(root); err != nil {
		t.Fatal(err)
	}
	h := NewHandler(slog.New(slog.NewTextHandler(io.Discard, nil)), root, config.DefaultSettings())
	first, err := tpl.NewStore(root).List()
	if err != nil || len(first) != 1 {
		t.Fatalf("first-run template setup: %d %v", len(first), err)
	}
	settings, err := config.LoadSettings(root)
	if err != nil || settings.DefaultTemplateID != first[0].ID {
		t.Fatalf("default template setting: %+v %v", settings, err)
	}
	get := httptest.NewRecorder()
	h.ServeHTTP(get, httptest.NewRequest(http.MethodGet, "/templates/new", nil))
	csrf := ""
	for _, c := range get.Result().Cookies() {
		if c.Name == "sygnetra_csrf" {
			csrf = c.Value
		}
	}
	values := url.Values{"csrf_token": {csrf}, "name": {"ECDSA"}, "algorithm": {"ecdsa"}, "curve": {"P-384"}, "validity_days": {"180"}}
	post := func(path string, v url.Values) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(v.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", "http://"+req.Host)
		req.AddCookie(&http.Cookie{Name: "sygnetra_csrf", Value: csrf})
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	created := post("/templates/save", values)
	if created.Code != http.StatusSeeOther {
		t.Fatalf("template create status=%d body=%s", created.Code, created.Body.String())
	}
	id := strings.TrimPrefix(created.Header().Get("Location"), "/templates/")
	edit := httptest.NewRecorder()
	h.ServeHTTP(edit, httptest.NewRequest(http.MethodGet, "/templates/"+id+"/edit", nil))
	if edit.Code != 200 || !strings.Contains(edit.Body.String(), `id="template-rsa-settings" hidden`) || !strings.Contains(edit.Body.String(), `id="template-ecdsa-settings"`) {
		t.Fatalf("ECDSA template form visibility status=%d", edit.Code)
	}
	if changed := post("/templates/"+id+"/default", url.Values{"csrf_token": {csrf}}); changed.Code != http.StatusSeeOther {
		t.Fatalf("set default status=%d", changed.Code)
	}
	settings, err = config.LoadSettings(root)
	if err != nil || settings.DefaultTemplateID != id {
		t.Fatalf("default change: %+v %v", settings, err)
	}
	if deleted := post("/templates/"+id+"/delete", url.Values{"csrf_token": {csrf}}); deleted.Code != http.StatusSeeOther {
		t.Fatalf("template delete status=%d body=%s", deleted.Code, deleted.Body.String())
	}
	settings, err = config.LoadSettings(root)
	if err != nil || settings.DefaultTemplateID != first[0].ID {
		t.Fatalf("default recovery after delete: %+v %v", settings, err)
	}
}

func TestAdministrationSettingsAndUserWorkflows(t *testing.T) {
	root := t.TempDir()
	if err := storage.Initialize(root); err != nil {
		t.Fatal(err)
	}
	h := NewHandler(slog.New(slog.NewTextHandler(io.Discard, nil)), root, config.DefaultSettings())
	get := httptest.NewRecorder()
	h.ServeHTTP(get, httptest.NewRequest(http.MethodGet, "/administration", nil))
	if get.Code != http.StatusOK || !strings.Contains(get.Body.String(), "Expiry warning threshold") || !strings.Contains(get.Body.String(), "Default certificate template") {
		t.Fatalf("settings page status=%d", get.Code)
	}
	csrf := ""
	for _, c := range get.Result().Cookies() {
		if c.Name == "sygnetra_csrf" {
			csrf = c.Value
		}
	}
	post := func(path string, values url.Values) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(values.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", "http://"+req.Host)
		req.AddCookie(&http.Cookie{Name: "sygnetra_csrf", Value: csrf})
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	templates, err := tpl.NewStore(root).List()
	if err != nil || len(templates) != 1 {
		t.Fatalf("templates=%d err=%v", len(templates), err)
	}
	settings := post("/administration/settings", url.Values{"csrf_token": {csrf}, "warning_days": {"3650"}, "critical_days": {"365"}, "default_template_id": {templates[0].ID}})
	if settings.Code != http.StatusSeeOther {
		t.Fatalf("settings save status=%d body=%s", settings.Code, settings.Body.String())
	}
	loaded, err := config.LoadSettings(root)
	if err != nil || loaded.CAExpiryWarningDays != 3650 || loaded.CAExpiryCriticalDays != 365 {
		t.Fatalf("settings=(%+v, %v)", loaded, err)
	}
	invalid := post("/administration/settings", url.Values{"csrf_token": {csrf}, "warning_days": {"30"}, "critical_days": {"31"}, "default_template_id": {templates[0].ID}})
	if invalid.Code != http.StatusBadRequest || !strings.Contains(invalid.Body.String(), "critical must not exceed warning") {
		t.Fatalf("invalid settings response=%d body=%s", invalid.Code, invalid.Body.String())
	}
	created := post("/administration/users", url.Values{"csrf_token": {csrf}, "email": {"First.Last@Example.com"}, "role": {string(user.Operator)}})
	if created.Code != http.StatusSeeOther {
		t.Fatalf("user create status=%d body=%s", created.Code, created.Body.String())
	}
	userID := strings.TrimPrefix(created.Header().Get("Location"), "/administration/users/")
	detail := httptest.NewRecorder()
	h.ServeHTTP(detail, httptest.NewRequest(http.MethodGet, "/administration/users/"+userID, nil))
	if detail.Code != http.StatusOK || !strings.Contains(detail.Body.String(), "Provisioned · not yet authenticated") {
		t.Fatalf("user detail status=%d body=%s", detail.Code, detail.Body.String())
	}
	duplicate := post("/administration/users", url.Values{"csrf_token": {csrf}, "email": {"first.last@example.com"}, "role": {string(user.ReadOnly)}})
	if duplicate.Code != http.StatusBadRequest || !strings.Contains(duplicate.Body.String(), "already exists") {
		t.Fatalf("duplicate user response=%d body=%s", duplicate.Code, duplicate.Body.String())
	}
}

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
	noToken := httptest.NewRequest(http.MethodPost, "/cas/"+id+"/manage", strings.NewReader("name=Example+root&enabled=false"))
	noToken.AddCookie(&http.Cookie{Name: "sygnetra_csrf", Value: csrf})
	noToken.Header.Set("Origin", "http://"+noToken.Host)
	handler.ServeHTTP(withoutCSRF, noToken)
	if withoutCSRF.Code != http.StatusForbidden {
		t.Fatalf("state change without token status=%d", withoutCSRF.Code)
	}
	crossOrigin := httptest.NewRecorder()
	badOrigin := httptest.NewRequest(http.MethodPost, "/cas/"+id+"/manage", strings.NewReader("name=Example+root&enabled=false"))
	badOrigin.AddCookie(&http.Cookie{Name: "sygnetra_csrf", Value: csrf})
	badOrigin.Header.Set("Origin", "https://attacker.invalid")
	handler.ServeHTTP(crossOrigin, badOrigin)
	if crossOrigin.Code != http.StatusForbidden {
		t.Fatalf("cross-origin state change status=%d", crossOrigin.Code)
	}
	manageForm := url.Values{"csrf_token": {csrf}, "name": {"Updated root"}, "enabled": {"false"}}
	manage := httptest.NewRequest(http.MethodPost, "/cas/"+id+"/manage", strings.NewReader(manageForm.Encode()))
	manage.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	manage.Header.Set("Origin", "http://"+manage.Host)
	manage.AddCookie(&http.Cookie{Name: "sygnetra_csrf", Value: csrf})
	managed := httptest.NewRecorder()
	handler.ServeHTTP(managed, manage)
	if managed.Code != http.StatusSeeOther {
		t.Fatalf("manage status=%d body=%s", managed.Code, managed.Body.String())
	}
	updated := httptest.NewRecorder()
	handler.ServeHTTP(updated, httptest.NewRequest(http.MethodGet, "/cas/"+id, nil))
	if !strings.Contains(updated.Body.String(), "Updated root") || !strings.Contains(updated.Body.String(), "Disabled") {
		t.Fatalf("CA manage form did not save all fields: %s", updated.Body.String())
	}
}

func TestCombinedPEMImportWorkflow(t *testing.T) {
	root := t.TempDir()
	if err := storage.Initialize(root); err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	users := user.NewStore(root)
	admin, err := users.Create("admin@example.com", user.Administrator)
	if err != nil {
		t.Fatal(err)
	}
	admin, err = users.Authenticate("issuer", "admin", admin.Email)
	if err != nil {
		t.Fatal(err)
	}
	sessionID := "admin-session"
	key := sha256.Sum256([]byte(sessionID))
	o := &oidcAuth{cfg: config.Config{OIDCRedirect: "https://sygnetra.example/auth/callback"}, users: users, logger: logger, sessions: map[[32]byte]session{key: {User: admin, CSRF: "review-token", Expires: time.Now().Add(time.Hour)}}}
	handler := newHandler(logger, root, config.DefaultSettings(), o)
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
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: sessionID})
	resp := httptest.NewRecorder()
	handler.ServeHTTP(resp, req)
	if resp.Code != http.StatusSeeOther {
		t.Fatalf("import status=%d body=%s", resp.Code, resp.Body.String())
	}
	id := strings.TrimPrefix(resp.Header().Get("Location"), "/cas/")
	detail := httptest.NewRecorder()
	detailRequest := httptest.NewRequest(http.MethodGet, "/cas/"+id, nil)
	detailRequest.AddCookie(&http.Cookie{Name: sessionCookie, Value: sessionID})
	handler.ServeHTTP(detail, detailRequest)
	if detail.Code != http.StatusOK || !strings.Contains(detail.Body.String(), "Imported from UI") || !strings.Contains(detail.Body.String(), "Eligible to issue") {
		t.Fatalf("import detail status=%d body=%s", detail.Code, detail.Body.String())
	}
}
