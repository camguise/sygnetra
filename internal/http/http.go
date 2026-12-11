package httpapp

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/x509"
	"embed"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/camguise/sygnetra/internal/ca"
	"github.com/camguise/sygnetra/internal/certificate"
	"github.com/camguise/sygnetra/internal/config"
	"github.com/camguise/sygnetra/internal/identity"
	tpl "github.com/camguise/sygnetra/internal/template"
	"github.com/camguise/sygnetra/internal/user"
	"github.com/camguise/sygnetra/web"
	"software.sslmate.com/src/go-pkcs12"
)

//go:embed templates/*
var templatesFS embed.FS

type page struct {
	Title, Active, Content, CSRF, Error, Notice string
	CAs                                         []ca.Record
	CA                                          *ca.Record
	Certificates                                []certificate.Record
	Certificate                                 *certificate.Record
	Templates                                   []tpl.Metadata
	Users                                       []user.Record
	User                                        *user.Record
	Roles                                       []user.Role
	Template                                    *tpl.Metadata
	TemplateID                                  string
	IssueValues                                 map[string]string
	ReuseKey                                    bool
	EligibleCAs                                 []ca.Record
	Settings                                    config.Settings
	Query, CAFilter, StatusFilter               string
	IsReissue                                   bool
	ActionURL, ActionLabel                      string
	Authenticated, AuthPage                     bool
	CurrentRole                                 user.Role
	Dashboard                                   *dashboardSummary
}

type dashboardSummary struct {
	CAAvailable, CertificateCount, ActiveCertificates, ExpiringCertificates, ExpiredCertificates, InvalidCertificates, NeedsAttention int
	RecentCertificates                                                                                                                []certificate.Record
}

type application struct {
	logger    *slog.Logger
	templates *template.Template
	cas       *ca.Store
	certs     *certificate.Store
	tpls      *tpl.Store
	users     *user.Store
	settings  config.Settings
	root      string
	oidc      *oidcAuth
}

func NewHandler(logger *slog.Logger, dataDir string, settings config.Settings) http.Handler {
	return newHandler(logger, dataDir, settings, nil)
}

func NewHandlerWithConfig(logger *slog.Logger, cfg config.Config, settings config.Settings) (http.Handler, error) {
	var oidc *oidcAuth
	if cfg.OIDCClientID != "" {
		var err error
		oidc, err = newOIDCAuth(context.Background(), cfg, user.NewStore(cfg.DataDir), logger)
		if err != nil {
			return nil, err
		}
	}
	if oidc == nil {
		host, _, _ := net.SplitHostPort(cfg.ListenAddress)
		if !isLoopback(host) && !cfg.DevelopmentMode {
			return nil, errors.New("authentication is required when listening beyond loopback")
		}
	}
	return newHandler(logger, cfg.DataDir, settings, oidc), nil
}

func newHandler(logger *slog.Logger, dataDir string, settings config.Settings, oidc *oidcAuth) http.Handler {
	t, err := template.ParseFS(templatesFS, "templates/*.html")
	if err != nil {
		panic(err)
	}
	a := &application{logger: logger, templates: t, cas: ca.NewStore(dataDir), certs: certificate.NewStore(dataDir), tpls: tpl.NewStore(dataDir), users: user.NewStore(dataDir), settings: settings, root: dataDir, oidc: oidc}
	if strings.TrimSpace(os.Getenv("BOOTSTRAP_ADMIN_EMAIL")) != "" {
		_, created, bootstrapErr := a.users.Bootstrap(os.Getenv("BOOTSTRAP_ADMIN_EMAIL"))
		if bootstrapErr != nil {
			logger.Error("administrator bootstrap failed", "error", bootstrapErr)
		} else if created {
			logger.Info("bootstrap administrator created")
		} else {
			logger.Info("bootstrap administrator already established")
		}
	} else {
		logger.Info("administrator bootstrap skipped", "reason", "BOOTSTRAP_ADMIN_EMAIL is not configured")
	}
	if err := a.certs.Recover(); err != nil {
		panic(err)
	}
	if err := a.ensureDefaultTemplate(); err != nil {
		panic(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	static, _ := fs.Sub(web.Assets, "static")
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServer(http.FS(static))))
	if oidc != nil {
		mux.HandleFunc("GET /auth/login", func(w http.ResponseWriter, r *http.Request) { a.render(w, page{Title: "Sign in", AuthPage: true}, r) })
		mux.HandleFunc("GET /auth/start", oidc.login)
		mux.HandleFunc("GET /auth/callback", func(w http.ResponseWriter, r *http.Request) { oidc.callback(w, r) })
	}
	mux.HandleFunc("POST /auth/logout", func(w http.ResponseWriter, r *http.Request) {
		if oidc != nil {
			oidc.logout(w, r)
		} else {
			http.Redirect(w, r, "/", http.StatusSeeOther)
		}
	})
	mux.HandleFunc("GET /", a.dashboard)
	mux.HandleFunc("GET /cas", a.caList)
	mux.HandleFunc("GET /cas/new", a.caNew)
	mux.HandleFunc("POST /cas/create", a.caCreate)
	mux.HandleFunc("POST /cas/import", a.caImport)
	mux.HandleFunc("GET /cas/{id}/download", a.caDownload)
	mux.HandleFunc("POST /cas/{id}/manage", a.caManage)
	mux.HandleFunc("POST /cas/{id}/delete", a.caDelete)
	mux.HandleFunc("GET /cas/{id}", a.caDetail)
	mux.HandleFunc("GET /certificates", a.certificateList)
	mux.HandleFunc("GET /certificates/new", a.certificateNew)
	mux.HandleFunc("GET /certificates/validity", a.certificateValidity)
	mux.HandleFunc("POST /certificates/create", a.certificateCreate)
	mux.HandleFunc("GET /certificates/import", a.certificateImportPage)
	mux.HandleFunc("POST /certificates/import", a.certificateImport)
	mux.HandleFunc("GET /certificates/{id}/reissue", a.certificateReissuePage)
	mux.HandleFunc("POST /certificates/{id}/reissue", a.certificateReissue)
	mux.HandleFunc("POST /certificates/{id}/delete", a.certificateDelete)
	mux.HandleFunc("GET /certificates/{id}/download/{kind}", a.certificateDownload)
	mux.HandleFunc("POST /certificates/{id}/download/p12", a.certificatePKCS12)
	mux.HandleFunc("GET /templates", a.templateList)
	mux.HandleFunc("GET /templates/new", a.templateNew)
	mux.HandleFunc("GET /templates/{id}/edit", a.templateEdit)
	mux.HandleFunc("POST /templates/save", a.templateSave)
	mux.HandleFunc("POST /templates/{id}/default", a.templateDefault)
	mux.HandleFunc("GET /templates/{id}", a.templateDetail)
	mux.HandleFunc("POST /templates/{id}/duplicate", a.templateDuplicate)
	mux.HandleFunc("POST /templates/{id}/delete", a.templateDelete)
	mux.HandleFunc("GET /administration", a.settingsPage)
	mux.HandleFunc("POST /administration/settings", a.settingsSave)
	mux.HandleFunc("GET /administration/users", a.userList)
	mux.HandleFunc("GET /administration/users/new", a.userNew)
	mux.HandleFunc("POST /administration/users", a.userCreate)
	mux.HandleFunc("GET /administration/users/{id}", a.userDetail)
	mux.HandleFunc("POST /administration/users/{id}/save", a.userSave)
	mux.HandleFunc("POST /administration/users/{id}/delete", a.userDelete)
	mux.HandleFunc("GET /certificates/{id}", a.certificateDetail)
	handler := loggingMiddleware(logger, csrfMiddleware(logger, mux))
	if oidc != nil {
		handler = oidc.middleware(handler)
	}
	return handler
}

func isLoopback(host string) bool {
	return host == "localhost" || (net.ParseIP(host) != nil && net.ParseIP(host).IsLoopback())
}

func (a *application) persistSettings() error { return config.SaveSettings(a.root, a.settings) }

func (a *application) settingsPage(w http.ResponseWriter, r *http.Request) {
	items, err := a.tpls.List()
	if err != nil {
		a.fail(w, err)
		return
	}
	a.render(w, page{Title: "Administration", Active: "administration", Templates: items, Settings: a.settings, CSRF: a.csrfToken(w, r)}, r)
}

func (a *application) settingsSave(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		a.adminBadForm(w, r, err)
		return
	}
	warning, err := strconv.Atoi(r.FormValue("warning_days"))
	if err != nil {
		a.adminBadForm(w, r, errors.New("warning threshold must be a whole number from 1 to 3650"))
		return
	}
	critical, err := strconv.Atoi(r.FormValue("critical_days"))
	if err != nil {
		a.adminBadForm(w, r, errors.New("critical threshold must be a whole number from 1 to 3650"))
		return
	}
	templateID := r.FormValue("default_template_id")
	if !identity.Validate(templateID, identity.Template) {
		a.adminBadForm(w, r, errors.New("select an existing default template"))
		return
	}
	if _, err := a.tpls.Get(templateID); err != nil {
		a.adminBadForm(w, r, errors.New("select an existing default template"))
		return
	}
	next := a.settings
	next.CAExpiryWarningDays, next.CAExpiryCriticalDays, next.DefaultTemplateID = warning, critical, templateID
	if err := next.Validate(); err != nil {
		a.adminBadForm(w, r, err)
		return
	}
	if err := config.SaveSettings(a.root, next); err != nil {
		a.fail(w, err)
		return
	}
	a.settings = next
	http.Redirect(w, r, "/administration", http.StatusSeeOther)
}

func (a *application) userList(w http.ResponseWriter, r *http.Request) {
	items, err := a.users.List()
	if err != nil {
		a.fail(w, err)
		return
	}
	a.render(w, page{Title: "Users", Active: "administration", Users: items, CSRF: a.csrfToken(w, r)}, r)
}

func (a *application) userNew(w http.ResponseWriter, r *http.Request) {
	a.render(w, page{Title: "Provision user", Active: "administration", Roles: []user.Role{user.Administrator, user.Operator, user.ReadOnly}, CSRF: a.csrfToken(w, r)}, r)
}

func (a *application) userCreate(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		a.adminBadForm(w, r, err)
		return
	}
	record, err := a.users.Create(r.FormValue("email"), user.Role(r.FormValue("role")))
	if err != nil {
		a.adminBadForm(w, r, err)
		return
	}
	http.Redirect(w, r, "/administration/users/"+record.ID, http.StatusSeeOther)
}

func (a *application) userDetail(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !identity.Validate(id, identity.User) {
		http.NotFound(w, r)
		return
	}
	record, err := a.users.Get(id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	a.render(w, page{Title: "User details", Active: "administration", User: &record, Roles: []user.Role{user.Administrator, user.Operator, user.ReadOnly}, CSRF: a.csrfToken(w, r)}, r)
}

func (a *application) userSave(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		a.adminBadForm(w, r, err)
		return
	}
	enabled := r.FormValue("enabled") == "true"
	record, err := a.users.Update(r.PathValue("id"), r.FormValue("email"), user.Role(r.FormValue("role")), enabled, principalFrom(r).User.ID)
	if err != nil {
		a.adminBadForm(w, r, err)
		return
	}
	http.Redirect(w, r, "/administration/users/"+record.ID, http.StatusSeeOther)
}

func (a *application) userDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := a.users.Delete(id, principalFrom(r).User.ID); err != nil {
		a.adminBadForm(w, r, err)
		return
	}
	http.Redirect(w, r, "/administration/users", http.StatusSeeOther)
}

func (a *application) adminBadForm(w http.ResponseWriter, r *http.Request, err error) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusBadRequest)
	p := page{Title: "Administration", Active: "administration", Error: err.Error(), CSRF: a.csrfToken(w, r), Roles: []user.Role{user.Administrator, user.Operator, user.ReadOnly}}
	switch {
	case strings.HasPrefix(r.URL.Path, "/administration/settings"):
		p.Templates, _ = a.tpls.List()
		p.Settings = a.settings
		if v, e := strconv.Atoi(r.FormValue("warning_days")); e == nil {
			p.Settings.CAExpiryWarningDays = v
		}
		if v, e := strconv.Atoi(r.FormValue("critical_days")); e == nil {
			p.Settings.CAExpiryCriticalDays = v
		}
		if r.FormValue("default_template_id") != "" {
			p.Settings.DefaultTemplateID = r.FormValue("default_template_id")
		}
		a.executeLayout(w, r, p)
	case strings.HasSuffix(r.URL.Path, "/users"):
		a.executeLayout(w, r, p)
	case strings.HasSuffix(r.URL.Path, "/save"):
		record, e := a.users.Get(r.PathValue("id"))
		if e == nil {
			p.User = &record
			p.User.Email = r.FormValue("email")
			p.User.Role = user.Role(r.FormValue("role"))
			p.User.Enabled = r.FormValue("enabled") == "true"
		}
		a.executeLayout(w, r, p)
	case strings.HasSuffix(r.URL.Path, "/delete"):
		record, e := a.users.Get(r.PathValue("id"))
		if e == nil {
			p.User = &record
			p.Title = "User details"
		}
		a.executeLayout(w, r, p)
	default:
		p.Title = "Provision user"
		if r.FormValue("email") != "" {
			p.User = &user.Record{Email: r.FormValue("email"), Role: user.Role(r.FormValue("role"))}
		}
		a.executeLayout(w, r, p)
	}
}

func (a *application) ensureDefaultTemplate() error {
	items, err := a.tpls.List()
	if err != nil {
		return err
	}
	if len(items) == 0 {
		m, err := a.tpls.Save(tpl.Metadata{Name: "Default server certificate", Description: "General purpose TLS server certificate defaults.", Algorithm: "rsa", KeyBits: 2048, ValidityDays: 365})
		if err != nil {
			return err
		}
		a.settings.DefaultTemplateID = m.ID
		return a.persistSettings()
	}
	if a.settings.DefaultTemplateID != "" {
		if _, err = a.tpls.Get(a.settings.DefaultTemplateID); err == nil {
			return nil
		}
	}
	a.settings.DefaultTemplateID = items[0].ID
	return a.persistSettings()
}

func (a *application) templateList(w http.ResponseWriter, r *http.Request) {
	items, err := a.tpls.List()
	if err != nil {
		a.fail(w, err)
		return
	}
	a.render(w, page{Title: "Certificate templates", Active: "templates", Templates: items, TemplateID: a.settings.DefaultTemplateID, CSRF: a.csrfToken(w, r)}, r)
}
func (a *application) templateNew(w http.ResponseWriter, r *http.Request) {
	items, _ := a.tpls.List()
	a.render(w, page{Title: "New certificate template", Active: "templates", Templates: items, CSRF: a.csrfToken(w, r)}, r)
}
func (a *application) templateEdit(w http.ResponseWriter, r *http.Request) {
	m, err := a.tpls.Get(r.PathValue("id"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	a.render(w, page{Title: "Edit certificate template", Active: "templates", Template: &m, CSRF: a.csrfToken(w, r)}, r)
}
func (a *application) templateDefault(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, err := a.tpls.Get(id); err != nil {
		http.NotFound(w, r)
		return
	}
	next := a.settings
	next.DefaultTemplateID = id
	if err := config.SaveSettings(a.root, next); err != nil {
		a.fail(w, err)
		return
	}
	a.settings = next
	http.Redirect(w, r, "/templates/"+id, http.StatusSeeOther)
}
func (a *application) templateDetail(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !identity.Validate(id, identity.Template) {
		http.NotFound(w, r)
		return
	}
	m, err := a.tpls.Get(id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	a.render(w, page{Title: m.Name, Active: "templates", Template: &m, TemplateID: a.settings.DefaultTemplateID, CSRF: a.csrfToken(w, r)}, r)
}
func (a *application) templateSave(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		a.badForm(w, r, err)
		return
	}
	m := tpl.Metadata{ID: r.FormValue("id"), Name: r.FormValue("name"), Description: r.FormValue("description"), Organization: r.FormValue("organization"), OrganizationalUnit: r.FormValue("organizational_unit"), Country: r.FormValue("country"), Province: r.FormValue("province"), Locality: r.FormValue("locality"), Algorithm: r.FormValue("algorithm"), Curve: r.FormValue("curve")}
	m.KeyBits, _ = strconv.Atoi(r.FormValue("key_bits"))
	m.ValidityDays, _ = strconv.Atoi(r.FormValue("validity_days"))
	m, err := a.tpls.Save(m)
	if err != nil {
		a.badForm(w, r, err)
		return
	}
	if r.FormValue("make_default") == "true" || a.settings.DefaultTemplateID == "" {
		next := a.settings
		next.DefaultTemplateID = m.ID
		if err = config.SaveSettings(a.root, next); err != nil {
			a.fail(w, err)
			return
		}
		a.settings = next
	}
	http.Redirect(w, r, "/templates/"+m.ID, http.StatusSeeOther)
}
func (a *application) templateDuplicate(w http.ResponseWriter, r *http.Request) {
	m, err := a.tpls.Duplicate(r.PathValue("id"))
	if err != nil {
		a.badForm(w, r, err)
		return
	}
	http.Redirect(w, r, "/templates/"+m.ID, http.StatusSeeOther)
}
func (a *application) templateDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	items, _ := a.tpls.List()
	if len(items) <= 1 {
		a.badForm(w, r, errors.New("the last certificate template cannot be deleted"))
		return
	}
	if a.settings.DefaultTemplateID == id {
		items, _ := a.tpls.List()
		if len(items) < 2 {
			a.badForm(w, r, errors.New("the last certificate template cannot be deleted"))
			return
		}
		next := a.settings
		for _, item := range items {
			if item.ID != id {
				next.DefaultTemplateID = item.ID
				break
			}
		}
		if err := config.SaveSettings(a.root, next); err != nil {
			a.fail(w, err)
			return
		}
		a.settings = next
	}
	if err := a.tpls.Delete(id); err != nil {
		a.badForm(w, r, err)
		return
	}
	http.Redirect(w, r, "/templates", http.StatusSeeOther)
}

func (a *application) certificateList(w http.ResponseWriter, r *http.Request) {
	items, err := a.certs.List()
	if err != nil {
		a.fail(w, err)
		return
	}
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	caID := r.URL.Query().Get("ca")
	status := r.URL.Query().Get("status")
	filtered := items[:0]
	for _, x := range items {
		if q != "" && !strings.Contains(strings.ToLower(x.CommonName+" "+strings.Join(x.DNSNames, " ")+" "+strings.Join(x.IPAddresses, " ")), q) {
			continue
		}
		if caID != "" && x.CAID != caID {
			continue
		}
		if status != "" && x.Status != status {
			continue
		}
		filtered = append(filtered, x)
	}
	cas, _ := a.caListRecords()
	a.render(w, page{Title: "Certificates", Active: "certificates", Certificates: filtered, CAs: cas, Query: q, CAFilter: caID, StatusFilter: status, CSRF: a.csrfToken(w, r)}, r)
}
func (a *application) certificateNew(w http.ResponseWriter, r *http.Request) {
	a.renderIssueForm(w, r, nil)
}
func (a *application) renderIssueForm(w http.ResponseWriter, r *http.Request, old *certificate.Record) {
	a.renderIssueFormValues(w, r, old, nil, false, nil, "")
}
func (a *application) renderIssueFormValues(w http.ResponseWriter, r *http.Request, old *certificate.Record, input *certificate.Input, reuseKey bool, values map[string]string, validationError string) {
	templates, _ := a.tpls.List()
	templateID := a.settings.DefaultTemplateID
	if old != nil && old.TemplateID != "" {
		templateID = old.TemplateID
	}
	if input != nil && input.TemplateID != "" {
		templateID = input.TemplateID
	}
	defaultTemplate, _ := a.tpls.Get(templateID)
	if old != nil {
		defaultTemplate.Organization = old.Organization
		defaultTemplate.OrganizationalUnit = old.OrganizationalUnit
		defaultTemplate.Country = old.Country
		defaultTemplate.Province = old.Province
		defaultTemplate.Locality = old.Locality
		defaultTemplate.Algorithm = strings.ToLower(old.KeyAlgorithm)
		if old.KeyAlgorithm == "RSA" {
			fmt.Sscanf(old.KeyParameters, "%d-bit", &defaultTemplate.KeyBits)
		} else {
			defaultTemplate.Curve = old.KeyParameters
		}
		defaultTemplate.ValidityDays = int(old.Certificate.NotAfter.Sub(old.Certificate.NotBefore).Hours() / 24)
	}
	if input != nil {
		defaultTemplate.Organization = input.Organization
		defaultTemplate.OrganizationalUnit = input.OrganizationalUnit
		defaultTemplate.Country = input.Country
		defaultTemplate.Province = input.Province
		defaultTemplate.Locality = input.Locality
		defaultTemplate.Algorithm = input.Algorithm
		defaultTemplate.KeyBits = input.KeyBits
		defaultTemplate.Curve = input.Curve
		defaultTemplate.ValidityDays = input.ValidityDays
	}
	cas, _ := a.caListRecords()
	eligible := cas[:0]
	for _, x := range cas {
		if x.Eligible {
			eligible = append(eligible, x)
		}
	}
	title := "Issue certificate"
	if old != nil {
		title = "Reissue certificate"
	}
	a.render(w, page{Title: title, Active: "certificates", Templates: templates, TemplateID: templateID, Template: &defaultTemplate, EligibleCAs: eligible, Certificate: old, IsReissue: old != nil, IssueValues: values, ReuseKey: reuseKey, Error: validationError, CSRF: a.csrfToken(w, r)}, r)
}

func (a *application) certificateValidity(w http.ResponseWriter, r *http.Request) {
	days, err := strconv.Atoi(r.URL.Query().Get("validity_days"))
	if err != nil || days < 1 || days > 3650 {
		http.Error(w, "Enter a validity period from 1 to 3650 days.", http.StatusBadRequest)
		return
	}
	issuer, err := a.cas.Get(r.URL.Query().Get("ca_id"))
	if err != nil || issuer.Certificate == nil {
		http.Error(w, "Select an eligible issuing CA to preview expiry.", http.StatusBadRequest)
		return
	}
	requested := time.Now().UTC().Add(time.Duration(days) * 24 * time.Hour)
	effective := requested
	if issuer.Certificate.NotAfter.Before(effective) {
		effective = issuer.Certificate.NotAfter
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if effective.Before(requested) {
		_, _ = fmt.Fprintf(w, "<span class=\"text-warning\">Effective expiry is capped by the selected CA: %s</span>", template.HTMLEscapeString(effective.Format("2006-01-02 15:04 MST")))
	} else {
		_, _ = fmt.Fprintf(w, "<span>Effective expiry: %s</span>", template.HTMLEscapeString(effective.Format("2006-01-02 15:04 MST")))
	}
}
func (a *application) issueInput(r *http.Request) certificate.Input {
	v := func(k string) string { return r.FormValue(k) }
	n, _ := strconv.Atoi(v("validity_days"))
	bits, _ := strconv.Atoi(v("key_bits"))
	return certificate.Input{TemplateID: v("template_id"), CAID: v("ca_id"), CommonName: v("common_name"), Organization: v("organization"), OrganizationalUnit: v("organizational_unit"), Country: v("country"), Province: v("province"), Locality: v("locality"), Algorithm: v("algorithm"), KeyBits: bits, Curve: v("curve"), ValidityDays: n, DNSNames: splitLines(r.Form["dns_name"]), IPAddresses: splitLines(r.Form["ip_address"])}
}

func splitLines(values []string) []string {
	var out []string
	for _, v := range values {
		for _, line := range strings.Split(v, "\n") {
			if line = strings.TrimSpace(line); line != "" {
				out = append(out, line)
			}
		}
	}
	return out
}

func (a *application) applyTemplate(in certificate.Input) certificate.Input {
	if in.TemplateID == "" {
		in.TemplateID = a.settings.DefaultTemplateID
	}
	m, err := a.tpls.Get(in.TemplateID)
	if err != nil {
		return in
	}
	if in.Organization == "" {
		in.Organization = m.Organization
	}
	if in.OrganizationalUnit == "" {
		in.OrganizationalUnit = m.OrganizationalUnit
	}
	if in.Country == "" {
		in.Country = m.Country
	}
	if in.Province == "" {
		in.Province = m.Province
	}
	if in.Locality == "" {
		in.Locality = m.Locality
	}
	if in.Algorithm == "" {
		in.Algorithm = m.Algorithm
	}
	if in.KeyBits == 0 {
		in.KeyBits = m.KeyBits
	}
	if in.Curve == "" {
		in.Curve = m.Curve
	}
	if in.ValidityDays == 0 {
		in.ValidityDays = m.ValidityDays
	}
	return in
}
func (a *application) certificateCreate(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		a.badForm(w, r, err)
		return
	}
	in := a.issueInput(r)
	in = a.applyTemplate(in)
	issuer, err := a.cas.Get(in.CAID)
	if err != nil {
		a.badForm(w, r, errors.New("select a valid issuing CA"))
		return
	}
	issuer = ca.ApplyStatus(issuer, a.settings.CAExpiryWarningDays, a.settings.CAExpiryCriticalDays, time.Now())
	if !issuer.Eligible {
		a.badForm(w, r, errors.New("selected CA is not eligible to issue"))
		return
	}
	key, err := a.cas.SigningKey(in.CAID)
	if err != nil {
		a.badForm(w, r, errors.New("selected CA cannot sign certificates"))
		return
	}
	mat, _, err := certificate.Issue(in, issuer.Certificate, key, time.Now())
	if err != nil {
		a.badForm(w, r, err)
		return
	}
	meta := metadataFromInput(in, issuer.Certificate)
	rec, err := a.certs.Create(meta, mat)
	if err != nil {
		a.fail(w, err)
		return
	}
	a.logger.Info("certificate issued", "certificate_id", rec.ID, "ca_id", rec.CAID)
	http.Redirect(w, r, "/certificates/"+rec.ID, http.StatusSeeOther)
}

func (a *application) certificateImportPage(w http.ResponseWriter, r *http.Request) {
	cas, _ := a.caListRecords()
	a.render(w, page{Title: "Import certificate", Active: "certificates", CAs: cas, CSRF: a.csrfToken(w, r)}, r)
}
func (a *application) certificateImport(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 12<<20)
	if err := r.ParseMultipartForm(12 << 20); err != nil {
		a.badForm(w, r, errors.New("upload is too large or invalid"))
		return
	}
	caID := r.FormValue("ca_id")
	if caID == "" {
		if p := principalFrom(r); p.User.ID != "" && p.User.Role != user.Administrator {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
	}
	f, _, err := r.FormFile("certificate")
	if err != nil {
		a.badForm(w, r, errors.New("certificate or PKCS#12 file is required"))
		return
	}
	defer f.Close()
	data, err := io.ReadAll(f)
	if err != nil {
		a.badForm(w, r, err)
		return
	}
	var key []byte
	if k, _, e := r.FormFile("private_key"); e == nil {
		defer k.Close()
		key, err = io.ReadAll(k)
		if err != nil {
			a.badForm(w, r, err)
			return
		}
		if len(key) == 0 {
			a.badForm(w, r, errors.New("private key upload is empty"))
			return
		}
	}
	password := r.FormValue("password")
	mat, cert, chain, err := certificate.ParseImport(data, key, password)
	password = ""
	if err != nil {
		a.badForm(w, r, err)
		return
	}
	if caID == "" {
		caFile, _, e := r.FormFile("issuing_ca")
		if e != nil {
			a.badForm(w, r, errors.New("select an existing CA or provide its certificate"))
			return
		}
		defer caFile.Close()
		caData, e := io.ReadAll(caFile)
		if e != nil {
			a.badForm(w, r, e)
			return
		}
		var caKey []byte
		if keyFile, _, e := r.FormFile("issuing_ca_key"); e == nil {
			defer keyFile.Close()
			caKey, e = io.ReadAll(keyFile)
			if e != nil {
				a.badForm(w, r, e)
				return
			}
			if len(caKey) == 0 {
				a.badForm(w, r, errors.New("CA private key upload is empty"))
				return
			}
		}
		caMaterial, e := ca.ParseImport(caData, caKey)
		if e != nil {
			a.badForm(w, r, e)
			return
		}
		candidateIssuer, e := ca.ParseCertificate(caMaterial.CertificateDER)
		if e != nil || certificate.VerifyIssuer(cert, candidateIssuer) != nil {
			a.badForm(w, r, errors.New("imported CA does not issue this server certificate"))
			return
		}
		name := strings.TrimSpace(r.FormValue("issuing_ca_name"))
		if name == "" {
			name = cert.Issuer.CommonName
		}
		caRecord, e := a.cas.Create(name, caMaterial)
		if e != nil {
			a.badForm(w, r, e)
			return
		}
		caID = caRecord.ID
	}
	issuer, err := a.cas.Get(caID)
	if err != nil || issuer.Certificate == nil {
		a.badForm(w, r, errors.New("select the certificate's issuing CA"))
		return
	}
	if err = certificate.VerifyIssuer(cert, issuer.Certificate); err != nil {
		a.badForm(w, r, err)
		return
	}
	meta := metadataFromCert(cert, caID, chain)
	rec, err := a.certs.Create(meta, mat)
	if err != nil {
		if caID != "" && r.FormValue("ca_id") == "" {
			if cleanupErr := a.cas.Delete(caID); cleanupErr != nil {
				a.logger.Error("could not remove CA after failed certificate import", "ca_id", caID, "error", cleanupErr)
				err = fmt.Errorf("certificate import failed and the newly imported CA could not be removed: %w", err)
			}
		}
		a.fail(w, err)
		return
	}
	a.logger.Info("certificate imported", "certificate_id", rec.ID, "ca_id", caID)
	http.Redirect(w, r, "/certificates/"+rec.ID, http.StatusSeeOther)
}
func (a *application) certificateDetail(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !identity.Validate(id, identity.Certificate) {
		http.NotFound(w, r)
		return
	}
	item, err := a.certs.Get(id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	issuer, _ := a.cas.Get(item.CAID)
	title := item.CommonName
	if title == "" {
		title = "Unnamed certificate"
	}
	a.render(w, page{Title: title, Active: "certificates", Certificate: &item, CAs: []ca.Record{issuer}, CSRF: a.csrfToken(w, r)}, r)
}
func (a *application) certificateReissuePage(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	item, err := a.certs.Get(id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	a.renderIssueForm(w, r, &item)
}
func (a *application) certificateReissue(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		a.badForm(w, r, err)
		return
	}
	id := r.PathValue("id")
	old, err := a.certs.Get(id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	in := a.issueInput(r)
	in = a.applyTemplate(in)
	issuer, err := a.cas.Get(in.CAID)
	if err != nil {
		a.badForm(w, r, errors.New("select a valid issuing CA"))
		return
	}
	issuer = ca.ApplyStatus(issuer, a.settings.CAExpiryWarningDays, a.settings.CAExpiryCriticalDays, time.Now())
	if !issuer.Eligible {
		a.badForm(w, r, errors.New("selected CA is not eligible to issue"))
		return
	}
	var material certificate.Material
	var reusedKeyPEM []byte
	signingKey, err := a.cas.SigningKey(in.CAID)
	if err != nil {
		a.badForm(w, r, errors.New("selected CA cannot sign certificates"))
		return
	}
	if r.FormValue("reuse_key") == "true" {
		if !old.HasPrivateKey {
			a.badForm(w, r, errors.New("existing private key is unavailable"))
			return
		}
		keyBytes, err := a.certs.Bytes(id, "private.key")
		if err != nil {
			a.fail(w, err)
			return
		}
		parsed, err := ca.ParsePrivateKey(keyBytes)
		if err != nil {
			a.badForm(w, r, err)
			return
		}
		reusedKeyPEM = keyBytes
		material, _, err = certificate.IssueWithKey(in, issuer.Certificate, signingKey, parsed, time.Now())
	} else {
		material, _, err = certificate.Issue(in, issuer.Certificate, signingKey, time.Now())
	}
	if err != nil {
		a.badForm(w, r, err)
		return
	}
	meta := metadataFromInput(in, issuer.Certificate)
	meta.ID = id
	if r.FormValue("reuse_key") == "true" {
		material.PrivateKeyPEM = reusedKeyPEM
	}
	if err = a.certs.Replace(id, meta, material); err != nil {
		a.fail(w, err)
		return
	}
	a.logger.Info("certificate reissued", "certificate_id", id, "ca_id", in.CAID)
	http.Redirect(w, r, "/certificates/"+id, http.StatusSeeOther)
}
func (a *application) certificateDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := a.certs.Delete(id); err != nil {
		a.badForm(w, r, err)
		return
	}
	a.logger.Info("certificate deleted", "certificate_id", id)
	http.Redirect(w, r, "/certificates", http.StatusSeeOther)
}
func (a *application) certificateDownload(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	kind := r.PathValue("kind")
	rec, err := a.certs.Get(id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	cert, err := a.certs.Bytes(id, "certificate.crt")
	if err != nil {
		a.fail(w, err)
		return
	}
	var body []byte
	switch kind {
	case "certificate":
		body = cert
	case "chain":
		body = append([]byte{}, cert...)
		for _, der := range rec.Chain {
			body = append(body, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
		}
	case "key":
		if !rec.Suitable {
			http.Error(w, "private key download is unavailable for an inspection-only certificate", http.StatusForbidden)
			return
		}
		if !rec.HasPrivateKey {
			http.Error(w, "private key is unavailable or does not match the certificate", http.StatusConflict)
			return
		}
		body, err = a.certs.Bytes(id, "private.key")
	case "combined":
		if !rec.Suitable {
			http.Error(w, "combined download is unavailable for an inspection-only certificate", http.StatusForbidden)
			return
		}
		if !rec.HasPrivateKey {
			http.Error(w, "private key is unavailable", http.StatusConflict)
			return
		}
		keyBytes, e := a.certs.Bytes(id, "private.key")
		if e != nil {
			a.fail(w, e)
			return
		}
		body = append(append([]byte{}, cert...), keyBytes...)
	default:
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, "private key is unavailable", http.StatusConflict)
		return
	}
	name := rec.ID + ".pem"
	if kind == "key" {
		name = rec.ID + ".key"
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	_, _ = w.Write(body)
}
func (a *application) certificatePKCS12(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		a.badForm(w, r, err)
		return
	}
	password := r.FormValue("password")
	if password == "" {
		a.badForm(w, r, errors.New("PKCS#12 export password is required"))
		return
	}
	id := r.PathValue("id")
	rec, err := a.certs.Get(id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if !rec.HasPrivateKey {
		a.badForm(w, r, errors.New("private key is unavailable"))
		return
	}
	if !rec.Suitable {
		a.badForm(w, r, errors.New("PKCS#12 export is unavailable for an inspection-only certificate"))
		return
	}
	keyBytes, err := a.certs.Bytes(id, "private.key")
	if err != nil {
		a.fail(w, err)
		return
	}
	key, err := ca.ParsePrivateKey(keyBytes)
	if err != nil {
		a.fail(w, err)
		return
	}
	issuer, err := a.cas.Get(rec.CAID)
	if err != nil || issuer.Certificate == nil {
		http.Error(w, "issuing CA certificate is unavailable", http.StatusConflict)
		return
	}
	if err = certificate.VerifyIssuer(rec.Certificate, issuer.Certificate); err != nil {
		http.Error(w, "stored certificate does not match its associated issuing CA", http.StatusConflict)
		return
	}
	bundle, err := pkcs12.Encode(rand.Reader, key, rec.Certificate, []*x509.Certificate{issuer.Certificate}, password)
	password = ""
	if err != nil {
		a.badForm(w, r, errors.New("could not create PKCS#12 bundle"))
		return
	}
	w.Header().Set("Content-Type", "application/x-pkcs12")
	w.Header().Set("Content-Disposition", `attachment; filename="`+id+`.p12"`)
	_, _ = w.Write(bundle)
}

func (a *application) page(title, active, content string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" && strings.HasSuffix(r.URL.Path, "/") {
			http.NotFound(w, r)
			return
		}
		a.render(w, page{Title: title, Active: active, Content: content, CSRF: a.csrfToken(w, r)}, r)
	}
}
func (a *application) dashboard(w http.ResponseWriter, r *http.Request) {
	cas, err := a.caListRecords()
	if err != nil {
		a.fail(w, err)
		return
	}
	certificates, err := a.certs.List()
	if err != nil {
		a.fail(w, err)
		return
	}
	summary := &dashboardSummary{CertificateCount: len(certificates)}
	for _, item := range cas {
		if item.Eligible {
			summary.CAAvailable++
		}
	}
	for _, item := range certificates {
		switch item.Status {
		case "Active":
			summary.ActiveCertificates++
		case "Expiring soon", "Critical expiry":
			summary.ExpiringCertificates++
		case "Expired":
			summary.ExpiredCertificates++
		default:
			summary.InvalidCertificates++
		}
	}
	summary.NeedsAttention = summary.ExpiringCertificates + summary.ExpiredCertificates + summary.InvalidCertificates
	sort.Slice(certificates, func(i, j int) bool { return certificates[i].CreatedAt.After(certificates[j].CreatedAt) })
	if len(certificates) > 5 {
		certificates = certificates[:5]
	}
	summary.RecentCertificates = certificates
	a.render(w, page{Title: "Dashboard", Active: "dashboard", Dashboard: summary, CAs: cas, CSRF: a.csrfToken(w, r)}, r)
}
func (a *application) caList(w http.ResponseWriter, r *http.Request) {
	items, err := a.caListRecords()
	if err != nil {
		a.fail(w, err)
		return
	}
	a.render(w, page{Title: "Certificate Authorities", Active: "cas", CAs: items, CSRF: a.csrfToken(w, r)}, r)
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
	a.render(w, page{Title: "Add Certificate Authority", Active: "cas", CSRF: a.csrfToken(w, r)}, r)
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
	certs, _ := a.certs.List()
	associated := certs[:0]
	for _, cert := range certs {
		if cert.CAID == id {
			associated = append(associated, cert)
		}
	}
	a.render(w, page{Title: item.Name, Active: "cas", CA: &item, Certificates: associated, CSRF: a.csrfToken(w, r)}, r)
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
			if len(keyData) == 0 {
				a.badForm(w, r, errors.New("CA private key upload is empty"))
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
func (a *application) caManage(w http.ResponseWriter, r *http.Request) {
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
	value := r.FormValue("enabled")
	if value != "true" && value != "false" {
		a.badForm(w, r, errors.New("invalid issuance setting"))
		return
	}
	enabled := value == "true"
	if err := a.cas.Update(id, name, &enabled); err != nil {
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

func metadataFromInput(in certificate.Input, issuer *x509.Certificate) certificate.Metadata {
	var dns, ips []string
	for _, v := range in.DNSNames {
		dns = append(dns, strings.ToLower(strings.TrimSpace(v)))
	}
	for _, v := range in.IPAddresses {
		if ip := net.ParseIP(strings.TrimSpace(v)); ip != nil {
			ips = append(ips, ip.String())
		}
	}
	return certificate.Metadata{CAID: in.CAID, TemplateID: in.TemplateID, CommonName: strings.TrimSpace(in.CommonName), Organization: in.Organization, OrganizationalUnit: in.OrganizationalUnit, Country: in.Country, Province: in.Province, Locality: in.Locality, DNSNames: dns, IPAddresses: ips, Issuer: issuer.Subject.String(), CreatedAt: time.Now().UTC()}
}
func metadataFromCert(c *x509.Certificate, caID string, chain [][]byte) certificate.Metadata {
	return certificate.Metadata{CAID: caID, CommonName: c.Subject.CommonName, Organization: first(c.Subject.Organization), OrganizationalUnit: first(c.Subject.OrganizationalUnit), Country: first(c.Subject.Country), Province: first(c.Subject.Province), Locality: first(c.Subject.Locality), DNSNames: c.DNSNames, IPAddresses: ipsToStrings(c.IPAddresses), Issuer: c.Issuer.String(), Chain: chain, CreatedAt: time.Now().UTC()}
}
func first(v []string) string {
	if len(v) > 0 {
		return v[0]
	}
	return ""
}
func ipsToStrings(v []net.IP) []string {
	out := make([]string, 0, len(v))
	for _, ip := range v {
		out = append(out, ip.String())
	}
	return out
}
func (a *application) caSigningKey(id string) (any, error) { return a.cas.SigningKey(id) }
func pemEncode(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func (a *application) detail(kind, prefix string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !validResourceID(r.PathValue("id"), prefix) {
			http.NotFound(w, r)
			return
		}
		a.render(w, page{Title: kind, Content: "No " + kind + " exists with this identifier."}, r)
	}
}
func (a *application) render(w http.ResponseWriter, p page, r *http.Request) {
	a.preparePage(&p, r)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := a.templates.ExecuteTemplate(w, "layout.html", p); err != nil {
		a.logger.Error("render page", "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
	}
}

func (a *application) executeLayout(w http.ResponseWriter, r *http.Request, p page) {
	a.preparePage(&p, r)
	if err := a.templates.ExecuteTemplate(w, "layout.html", p); err != nil {
		a.logger.Error("render page", "error", err)
	}
}

func (a *application) preparePage(p *page, r *http.Request) {
	identity := principalFrom(r)
	p.Authenticated, p.CurrentRole = identity.User.ID != "", identity.User.Role
	if p.CSRF == "" {
		p.CSRF = identity.CSRF
	}
	if a.oidc == nil {
		p.CurrentRole = user.Administrator
	}
}
func (a *application) fail(w http.ResponseWriter, err error) {
	a.logger.Error("CA operation failed", "error", err)
	http.Error(w, "internal server error", http.StatusInternalServerError)
}
func (a *application) badForm(w http.ResponseWriter, r *http.Request, err error) {
	if strings.HasPrefix(r.URL.Path, "/certificates") && (strings.Contains(r.URL.Path, "/create") || strings.Contains(r.URL.Path, "/reissue")) {
		if parseErr := r.ParseForm(); parseErr == nil {
			input := a.applyTemplate(a.issueInput(r))
			values := make(map[string]string)
			for _, key := range []string{"template_id", "ca_id", "common_name", "organization", "organizational_unit", "country", "province", "locality", "dns_name", "ip_address", "algorithm", "key_bits", "curve", "validity_days"} {
				values[key] = r.FormValue(key)
			}
			var old *certificate.Record
			if strings.Contains(r.URL.Path, "/reissue") {
				item, getErr := a.certs.Get(r.PathValue("id"))
				if getErr == nil {
					old = &item
				}
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusBadRequest)
			a.renderIssueFormValues(w, r, old, &input, r.FormValue("reuse_key") == "true", values, err.Error())
			return
		}
	}
	if strings.HasPrefix(r.URL.Path, "/certificates") || strings.HasPrefix(r.URL.Path, "/templates") {
		target, label := "/certificates", "Back to certificates"
		switch {
		case strings.HasPrefix(r.URL.Path, "/certificates/import"):
			target, label = "/certificates/import", "Back to import"
		case strings.Contains(r.URL.Path, "/reissue"):
			target, label = "/certificates/"+r.PathValue("id")+"/reissue", "Back to reissue"
		case strings.Contains(r.URL.Path, "/create"):
			target, label = "/certificates/new", "Back to issuance"
		case strings.Contains(r.URL.Path, "/templates/save"):
			target, label = "/templates/new", "Back to templates"
			if id := r.FormValue("id"); identity.Validate(id, identity.Template) {
				target, label = "/templates/"+id+"/edit", "Back to template"
			}
		case strings.HasPrefix(r.URL.Path, "/templates"):
			target, label = "/templates", "Back to templates"
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusBadRequest)
		a.executeLayout(w, r, page{Title: "Certificate management", Error: err.Error(), Content: "The request could not be completed. Review the validation message and return to the form.", ActionURL: target, ActionLabel: label})
		return
	}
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
	p := page{Title: title, Active: "cas", CAs: items, Error: err.Error(), CSRF: a.csrfToken(w, r)}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusBadRequest)
	a.executeLayout(w, r, p)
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

func (a *application) csrfToken(w http.ResponseWriter, r *http.Request) string {
	if p := principalFrom(r); p.User.ID != "" {
		return p.CSRF
	}
	if c, err := r.Cookie("sygnetra_csrf"); err == nil && len(c.Value) == 43 {
		return c.Value
	}
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return ""
	}
	token := base64.RawURLEncoding.EncodeToString(raw[:])
	secure := r.TLS != nil
	if a.oidc != nil {
		redirect, err := url.Parse(a.oidc.cfg.OIDCRedirect)
		secure = secure || (err == nil && redirect.Scheme == "https")
	}
	http.SetCookie(w, &http.Cookie{Name: "sygnetra_csrf", Value: token, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: secure})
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
		p := principalFrom(r)
		cookie, err := r.Cookie("sygnetra_csrf")
		if err := r.ParseMultipartForm(12 << 20); err != nil && err != http.ErrNotMultipart {
			http.Error(w, "request rejected", http.StatusBadRequest)
			return
		}
		expected := ""
		if err == nil {
			expected = cookie.Value
		}
		if p.User.ID != "" {
			expected = p.CSRF
		}
		if expected == "" || subtle.ConstantTimeCompare([]byte(expected), []byte(r.FormValue("csrf_token"))) != 1 {
			logger.Warn("CSRF validation failed", "path", r.URL.Path)
			http.Error(w, "request rejected", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}
