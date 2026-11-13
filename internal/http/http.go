package httpapp

import (
	"embed"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"strings"

	"github.com/camguise/sygnetra/internal/identity"
	"github.com/camguise/sygnetra/web"
)

//go:embed templates/*
var templatesFS embed.FS

type page struct {
	Title   string
	Active  string
	Content string
}

type application struct {
	logger    *slog.Logger
	templates *template.Template
}

func NewHandler(logger *slog.Logger) http.Handler {
	t, err := template.ParseFS(templatesFS, "templates/*.html")
	if err != nil {
		panic(err)
	}
	a := &application{logger: logger, templates: t}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	static, _ := fs.Sub(web.Assets, "static")
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServer(http.FS(static))))
	mux.HandleFunc("GET /", a.page("Dashboard", "dashboard", "Your certificate infrastructure at a glance."))
	mux.HandleFunc("GET /cas", a.page("Certificate Authorities", "cas", "Certificate authority management will be available in a later phase."))
	mux.HandleFunc("GET /certificates", a.page("Certificates", "certificates", "Certificate management will be available in a later phase."))
	mux.HandleFunc("GET /administration", a.page("Administration", "administration", "Administration settings will be available in a later phase."))
	mux.HandleFunc("GET /cas/{id}", a.detail("Certificate Authority", "ca_"))
	mux.HandleFunc("GET /certificates/{id}", a.detail("Certificate", "cert_"))
	return loggingMiddleware(logger, mux)
}

func (a *application) page(title, active, content string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" && strings.HasSuffix(r.URL.Path, "/") {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if err := a.templates.ExecuteTemplate(w, "layout.html", page{Title: title, Active: active, Content: content}); err != nil {
			a.logger.Error("render page", "error", err)
			http.Error(w, "internal server error", http.StatusInternalServerError)
		}
	}
}

func (a *application) detail(kind, prefix string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if !validResourceID(id, prefix) {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if err := a.templates.ExecuteTemplate(w, "layout.html", page{Title: kind, Active: "", Content: "No " + kind + " exists with this identifier."}); err != nil {
			a.logger.Error("render detail page", "error", err)
			http.Error(w, "internal server error", http.StatusInternalServerError)
		}
	}
}

func validResourceID(id, prefix string) bool {
	kind := identity.ResourceType(strings.TrimSuffix(prefix, "_"))
	return identity.Validate(id, kind)
}

func loggingMiddleware(logger *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		logger.Info("http request", "method", r.Method, "path", r.URL.Path, "remote_addr", r.RemoteAddr)
		next.ServeHTTP(w, r)
	})
}
