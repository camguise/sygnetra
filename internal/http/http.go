package httpapp

import (
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"html/template"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/camguise/sygnetra/internal/ca"
	"github.com/camguise/sygnetra/internal/config"
	"github.com/camguise/sygnetra/internal/identity"
	"github.com/camguise/sygnetra/web"
)

//go:embed templates/*
var templatesFS embed.FS

type page struct {
	Title, Active, Content, CSRF, Error, Notice string
	CAs                                         []ca.Record
	CA                                          *ca.Record
}

type application struct {
	logger    *slog.Logger
	templates *template.Template
	cas       *ca.Store
	settings  config.Settings
}

func NewHandler(logger *slog.Logger, dataDir string, settings config.Settings) http.Handler {
	t, err := template.ParseFS(templatesFS, "templates/*.html")
	if err != nil {
		panic(err)
	}
	a := &application{logger: logger, templates: t, cas: ca.NewStore(dataDir), settings: settings}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	static, _ := fs.Sub(web.Assets, "static")
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServer(http.FS(static))))
	mux.HandleFunc("GET /", a.page("Dashboard", "dashboard", "Your certificate infrastructure at a glance."))
	mux.HandleFunc("GET /cas", a.caList)
	mux.HandleFunc("GET /cas/new", a.caNew)
	mux.HandleFunc("POST /cas/create", a.caCreate)
	mux.HandleFunc("POST /cas/import", a.caImport)
	mux.HandleFunc("GET /cas/{id}/download", a.caDownload)
	mux.HandleFunc("POST /cas/{id}/name", a.caName)
	mux.HandleFunc("POST /cas/{id}/issuance", a.caIssuance)
	mux.HandleFunc("POST /cas/{id}/delete", a.caDelete)
	mux.HandleFunc("GET /cas/{id}", a.caDetail)
	mux.HandleFunc("GET /certificates", a.page("Certificates", "certificates", "Certificate management will be available in a later phase."))
	mux.HandleFunc("GET /administration", a.page("Administration", "administration", "Administration settings will be managed here in a later phase."))
	mux.HandleFunc("GET /certificates/{id}", a.detail("Certificate", "cert_"))
	return loggingMiddleware(logger, csrfMiddleware(logger, mux))
}

func (a *application) page(title, active, content string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" && strings.HasSuffix(r.URL.Path, "/") {
			http.NotFound(w, r)
			return
		}
		a.render(w, page{Title: title, Active: active, Content: content, CSRF: csrfToken(w, r)})
	}
}
func (a *application) caList(w http.ResponseWriter, r *http.Request) {
	items, err := a.caListRecords()
	if err != nil {
		a.fail(w, err)
		return
	}
	a.render(w, page{Title: "Certificate Authorities", Active: "cas", CAs: items, CSRF: csrfToken(w, r)})
}
func (a *application) caListRecords() ([]ca.Record, error) {
	items, err := a.cas.List()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	for i := range items {
		items[i] = ca.ApplyStatus(items[i], a.settings.CAExpiryWarningDays, a.settings.CAExpiryCriticalDays, now)
	}
	return items, nil
}
func (a *application) caNew(w http.ResponseWriter, r *http.Request) {
	a.render(w, page{Title: "Add Certificate Authority", Active: "cas", CSRF: csrfToken(w, r)})
}
func (a *application) caDetail(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !identity.Validate(id, identity.CA) {
		http.NotFound(w, r)
		return
	}
	item, err := a.cas.Get(id)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			http.NotFound(w, r)
			return
		}
		a.fail(w, err)
		return
	}
	item = ca.ApplyStatus(item, a.settings.CAExpiryWarningDays, a.settings.CAExpiryCriticalDays, time.Now())
	a.render(w, page{Title: item.Name, Active: "cas", CA: &item, CSRF: csrfToken(w, r)})
}
func (a *application) caCreate(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := r.ParseForm(); err != nil {
		a.badForm(w, r, err)
		return
	}
	input := ca.CreateInput{Name: r.FormValue("name"), CommonName: r.FormValue("common_name"), Organization: r.FormValue("organization"), OrganizationalUnit: r.FormValue("organizational_unit"), Country: r.FormValue("country"), Province: r.FormValue("province"), Locality: r.FormValue("locality"), Algorithm: r.FormValue("algorithm")}
	if v := r.FormValue("validity_days"); v != "" {
		parsed, err := strconv.Atoi(v)
		if err != nil {
			a.badForm(w, r, errors.New("validity must be a whole number of days"))
			return
		}
		if parsed == 0 {
			a.badForm(w, r, errors.New("validity must be greater than zero"))
			return
		}
		input.ValidityDays = parsed
	}
	mat, err := ca.Generate(input, time.Now())
	if err != nil {
		a.badForm(w, r, err)
		return
	}
	record, err := a.cas.Create(input.Name, mat)
	if err != nil {
		a.fail(w, err)
		return
	}
	a.logger.Info("CA created", "ca_id", record.ID)
	http.Redirect(w, r, "/cas/"+record.ID, http.StatusSeeOther)
}
func (a *application) caImport(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 12<<20)
	if err := r.ParseMultipartForm(12 << 20); err != nil {
		a.badForm(w, r, errors.New("upload is too large or invalid"))
		return
	}
	name := r.FormValue("name")
	combinedFile, _, combinedErr := r.FormFile("combined_pem")
	var certData, keyData []byte
	if combinedErr == nil {
		defer combinedFile.Close()
		data, err := io.ReadAll(combinedFile)
		if err != nil {
			a.badForm(w, r, err)
			return
		}
		certData, keyData, err = ca.ParseCombinedPEM(data)
		if err != nil {
			a.badForm(w, r, err)
			return
		}
	} else {
		certFile, _, certErr := r.FormFile("certificate")
		keyFile, _, keyErr := r.FormFile("private_key")
		if certErr != nil {
			a.badForm(w, r, errors.New("certificate file is required"))
			return
		}
		defer certFile.Close()
		certData, certErr = io.ReadAll(certFile)
		if certErr != nil {
			a.badForm(w, r, certErr)
			return
		}
		if keyErr == nil {
			defer keyFile.Close()
			keyData, keyErr = io.ReadAll(keyFile)
			if keyErr != nil {
				a.badForm(w, r, keyErr)
				return
			}
		}
	}
	if strings.TrimSpace(name) == "" {
		a.badForm(w, r, errors.New("friendly name is required"))
		return
	}
	mat, err := ca.ParseImport(certData, keyData)
	if err != nil {
		a.badForm(w, r, err)
		return
	}
	record, err := a.cas.Create(name, mat)
	if err != nil {
		a.badForm(w, r, err)
		return
	}
	a.logger.Info("CA imported", "ca_id", record.ID)
	http.Redirect(w, r, "/cas/"+record.ID, http.StatusSeeOther)
}
func (a *application) caName(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		a.badForm(w, r, err)
		return
	}
	id := r.PathValue("id")
	name := r.FormValue("name")
	if strings.TrimSpace(name) == "" {
		a.badForm(w, r, errors.New("friendly name is required"))
		return
	}
	if err := a.cas.Update(id, name, nil); err != nil {
		a.badForm(w, r, err)
		return
	}
	http.Redirect(w, r, "/cas/"+id, http.StatusSeeOther)
}
func (a *application) caIssuance(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		a.badForm(w, r, err)
		return
	}
	value := r.FormValue("enabled")
	if value != "true" && value != "false" {
		a.badForm(w, r, errors.New("invalid issuance setting"))
		return
	}
	enabled := value == "true"
	id := r.PathValue("id")
	if err := a.cas.Update(id, "", &enabled); err != nil {
		a.badForm(w, r, err)
		return
	}
	http.Redirect(w, r, "/cas/"+id, http.StatusSeeOther)
}
func (a *application) caDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := a.cas.Delete(id); err != nil {
		a.badForm(w, r, err)
		return
	}
	a.logger.Info("CA deleted", "ca_id", id)
	http.Redirect(w, r, "/cas", http.StatusSeeOther)
}
func (a *application) caDownload(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !identity.Validate(id, identity.CA) {
		http.NotFound(w, r)
		return
	}
	rec, err := a.cas.Get(id)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			http.NotFound(w, r)
			return
		}
		a.fail(w, err)
		return
	}
	if rec.Certificate == nil {
		http.Error(w, "CA certificate is invalid", http.StatusConflict)
		return
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Content-Disposition", `attachment; filename="`+id+`.crt"`)
	_, _ = w.Write(pemEncode(rec.Certificate.Raw))
}
func pemEncode(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func (a *application) detail(kind, prefix string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !validResourceID(r.PathValue("id"), prefix) {
			http.NotFound(w, r)
			return
		}
		a.render(w, page{Title: kind, Content: "No " + kind + " exists with this identifier."})
	}
}
func (a *application) render(w http.ResponseWriter, p page) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := a.templates.ExecuteTemplate(w, "layout.html", p); err != nil {
		a.logger.Error("render page", "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
	}
}
func (a *application) fail(w http.ResponseWriter, err error) {
	a.logger.Error("CA operation failed", "error", err)
	http.Error(w, "internal server error", http.StatusInternalServerError)
}
func (a *application) badForm(w http.ResponseWriter, r *http.Request, err error) {
	a.logger.Info("CA form rejected", "reason", err.Error())
	items, _ := a.caListRecords()
	title := "Certificate Authorities"
	if strings.Contains(r.URL.Path, "/create") || strings.Contains(r.URL.Path, "/import") {
		title = "Add Certificate Authority"
	}
	if strings.Contains(r.URL.Path, "/name") || strings.Contains(r.URL.Path, "/issuance") || strings.Contains(r.URL.Path, "/delete") {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	p := page{Title: title, Active: "cas", CAs: items, Error: err.Error(), CSRF: csrfToken(w, r)}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusBadRequest)
	if renderErr := a.templates.ExecuteTemplate(w, "layout.html", p); renderErr != nil {
		a.logger.Error("render rejected CA form", "error", renderErr)
	}
}
func validResourceID(id, prefix string) bool {
	return identity.Validate(id, identity.ResourceType(strings.TrimSuffix(prefix, "_")))
}
func loggingMiddleware(logger *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		logger.Info("http request", "method", r.Method, "path", r.URL.Path, "remote_addr", r.RemoteAddr)
		next.ServeHTTP(w, r)
	})
}

func csrfToken(w http.ResponseWriter, r *http.Request) string {
	if c, err := r.Cookie("sygnetra_csrf"); err == nil && len(c.Value) == 43 {
		return c.Value
	}
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return ""
	}
	token := base64.RawURLEncoding.EncodeToString(raw[:])
	http.SetCookie(w, &http.Cookie{Name: "sygnetra_csrf", Value: token, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: r.TLS != nil})
	return token
}
func csrfMiddleware(logger *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			next.ServeHTTP(w, r)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 12<<20)
		if origin := r.Header.Get("Origin"); origin != "" {
			parsed, parseErr := url.Parse(origin)
			if parseErr != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host != r.Host {
				http.Error(w, "request rejected", http.StatusForbidden)
				return
			}
		}
		cookie, err := r.Cookie("sygnetra_csrf")
		if err != nil {
			http.Error(w, "request rejected", http.StatusForbidden)
			return
		}
		if err := r.ParseMultipartForm(12 << 20); err != nil && err != http.ErrNotMultipart {
			http.Error(w, "request rejected", http.StatusBadRequest)
			return
		}
		if subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(r.FormValue("csrf_token"))) != 1 {
			logger.Warn("CSRF validation failed", "path", r.URL.Path)
			http.Error(w, "request rejected", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}
