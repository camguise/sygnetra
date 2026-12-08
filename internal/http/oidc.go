package httpapp

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/camguise/sygnetra/internal/config"
	"github.com/camguise/sygnetra/internal/identity"
	"github.com/camguise/sygnetra/internal/user"
	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

const sessionCookie = "sygnetra_session"
const sessionLifetime = 8 * time.Hour

type principal struct {
	User user.Record
	CSRF string
}
type session struct {
	User    user.Record
	CSRF    string
	Expires time.Time
}
type loginAttempt struct {
	Verifier, Nonce string
	Expires         time.Time
}
type oidcClaims struct {
	Nonce         string `json:"nonce"`
	Email         string `json:"email"`
	EmailVerified bool   `json:"email_verified"`
}
type oidcAuth struct {
	cfg      config.Config
	provider *oidc.Provider
	verifier *oidc.IDTokenVerifier
	oauth    oauth2.Config
	users    *user.Store
	logger   *slog.Logger
	mu       sync.Mutex
	sessions map[[32]byte]session
	attempts map[string]loginAttempt
}

func newOIDCAuth(ctx context.Context, cfg config.Config, users *user.Store, logger *slog.Logger) (*oidcAuth, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	p, err := oidc.NewProvider(ctx, cfg.OIDCIssuer)
	if err != nil {
		return nil, fmt.Errorf("configure OIDC provider: %w", err)
	}
	return &oidcAuth{cfg: cfg, provider: p, verifier: p.Verifier(&oidc.Config{ClientID: cfg.OIDCClientID}), users: users, logger: logger,
		oauth: oauth2.Config{ClientID: cfg.OIDCClientID, ClientSecret: cfg.OIDCSecret, Endpoint: p.Endpoint(), RedirectURL: cfg.OIDCRedirect, Scopes: []string{oidc.ScopeOpenID, "email", "profile"}}, sessions: map[[32]byte]session{}, attempts: map[string]loginAttempt{}}, nil
}

func randomToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func (o *oidcAuth) login(w http.ResponseWriter, r *http.Request) {
	verifier, err := randomToken(32)
	if err != nil {
		http.Error(w, "sign-in unavailable", 500)
		return
	}
	state, err := randomToken(32)
	if err != nil {
		http.Error(w, "sign-in unavailable", 500)
		return
	}
	nonce, err := randomToken(32)
	if err != nil {
		http.Error(w, "sign-in unavailable", 500)
		return
	}
	o.mu.Lock()
	for existing, pending := range o.attempts {
		if time.Now().After(pending.Expires) {
			delete(o.attempts, existing)
		}
	}
	for key, current := range o.sessions {
		if time.Now().After(current.Expires) {
			delete(o.sessions, key)
		}
	}
	o.attempts[state] = loginAttempt{Verifier: verifier, Nonce: nonce, Expires: time.Now().Add(5 * time.Minute)}
	o.mu.Unlock()
	http.Redirect(w, r, o.oauth.AuthCodeURL(state, oauth2.SetAuthURLParam("nonce", nonce), oauth2.S256ChallengeOption(verifier)), http.StatusSeeOther)
}

func (o *oidcAuth) callback(w http.ResponseWriter, r *http.Request) {
	state, code := r.URL.Query().Get("state"), r.URL.Query().Get("code")
	o.mu.Lock()
	attempt, ok := o.attempts[state]
	delete(o.attempts, state)
	o.mu.Unlock()
	if !ok || time.Now().After(attempt.Expires) || r.URL.Query().Get("error") != "" || code == "" {
		o.reject(w, http.StatusUnauthorized, "invalid or expired authorization response")
		return
	}
	token, err := o.oauth.Exchange(r.Context(), code, oauth2.VerifierOption(attempt.Verifier))
	if err != nil {
		o.reject(w, http.StatusUnauthorized, "authorization code exchange failed")
		return
	}
	raw, ok := token.Extra("id_token").(string)
	if !ok {
		o.reject(w, http.StatusUnauthorized, "ID token missing")
		return
	}
	idToken, err := o.verifier.Verify(r.Context(), raw)
	if err != nil {
		o.reject(w, http.StatusUnauthorized, "ID token validation failed")
		return
	}
	var claims oidcClaims
	if idToken.Claims(&claims) != nil || !validTokenClaims(idToken, claims, o.cfg.OIDCIssuer, o.cfg.OIDCClientID, attempt.Nonce, time.Now()) {
		o.reject(w, http.StatusUnauthorized, "required identity claims invalid")
		return
	}
	if !emailMatchesDomain(claims.Email, o.cfg.OIDCDomain) {
		o.reject(w, http.StatusForbidden, "configured email domain mismatch")
		return
	}
	record, err := o.users.Authenticate(idToken.Issuer, idToken.Subject, claims.Email)
	if err != nil {
		o.reject(w, http.StatusForbidden, "provisioned account binding rejected")
		return
	}
	sessionID, err := randomToken(32)
	if err != nil {
		http.Error(w, "sign-in unavailable", 500)
		return
	}
	csrf, err := randomToken(32)
	if err != nil {
		http.Error(w, "sign-in unavailable", 500)
		return
	}
	key := sha256.Sum256([]byte(sessionID))
	o.mu.Lock()
	o.sessions[key] = session{User: record, CSRF: csrf, Expires: time.Now().Add(sessionLifetime)}
	o.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: sessionID, Path: "/", HttpOnly: true, Secure: o.cfg.OIDCRedirect[:5] == "https", SameSite: http.SameSiteLaxMode, MaxAge: int(sessionLifetime.Seconds())})
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func validTokenClaims(token *oidc.IDToken, claims oidcClaims, issuer, audience, nonce string, now time.Time) bool {
	return token != nil && token.Subject != "" && token.Nonce == nonce && token.Issuer == issuer && contains(token.Audience, audience) && token.Expiry.After(now) && !token.IssuedAt.IsZero() && !token.IssuedAt.After(now.Add(time.Minute)) && claims.Nonce == nonce && claims.EmailVerified && claims.Email != ""
}

func emailMatchesDomain(email, domain string) bool {
	if domain == "" {
		return true
	}
	parts := strings.Split(strings.ToLower(email), "@")
	return len(parts) == 2 && parts[0] != "" && parts[1] == strings.ToLower(domain)
}

func (o *oidcAuth) reject(w http.ResponseWriter, status int, reason string) {
	o.logger.Warn("OIDC sign-in failed", "reason", reason)
	http.Error(w, "sign-in failed", status)
}

func contains(values []string, value string) bool {
	for _, v := range values {
		if v == value {
			return true
		}
	}
	return false
}

func (o *oidcAuth) current(r *http.Request) (principal, bool) {
	c, err := r.Cookie(sessionCookie)
	if err != nil || c.Value == "" {
		return principal{}, false
	}
	key := sha256.Sum256([]byte(c.Value))
	o.mu.Lock()
	s, ok := o.sessions[key]
	if ok && time.Now().After(s.Expires) {
		delete(o.sessions, key)
		ok = false
	}
	o.mu.Unlock()
	if !ok {
		return principal{}, false
	}
	// Re-read the account so disabling or changing a role takes effect immediately.
	fresh, err := o.users.Get(s.User.ID)
	if err != nil || !fresh.Enabled || fresh.Deleted || fresh.Issuer != s.User.Issuer || fresh.Subject != s.User.Subject {
		o.mu.Lock()
		delete(o.sessions, key)
		o.mu.Unlock()
		return principal{}, false
	}
	return principal{User: fresh, CSRF: s.CSRF}, true
}

func principalFrom(r *http.Request) principal {
	p, _ := r.Context().Value(principal{}).(principal)
	return p
}
func withPrincipal(r *http.Request, p principal) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), principal{}, p))
}

func (o *oidcAuth) middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" || strings.HasPrefix(r.URL.Path, "/static/") || r.URL.Path == "/auth/login" || r.URL.Path == "/auth/start" || r.URL.Path == "/auth/callback" {
			next.ServeHTTP(w, r)
			return
		}
		p, ok := o.current(r)
		if !ok {
			if r.URL.Path == "/auth/logout" && r.Method == http.MethodPost {
				// Let the logout handler clear stale cookies. The outer CSRF
				// middleware still validates the request before it reaches it.
				next.ServeHTTP(w, r)
				return
			}
			if strings.HasPrefix(r.URL.Path, "/auth/") {
				http.NotFound(w, r)
				return
			}
			http.Redirect(w, r, "/auth/login", http.StatusSeeOther)
			return
		}
		r = withPrincipal(r, p)
		if r.URL.Path != "/auth/logout" || r.Method != http.MethodPost {
			if !allowed(r, p.User.Role) {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func allowed(r *http.Request, role user.Role) bool {
	admin := role == user.Administrator
	operator := admin || role == user.Operator
	path, method := r.URL.Path, r.Method
	if path == "/" {
		return method == http.MethodGet
	}
	if strings.HasPrefix(path, "/administration") {
		return admin
	}
	if strings.HasPrefix(path, "/templates") {
		return admin || (role == user.Operator && method == http.MethodGet && (path == "/templates" || validDetailPath(path, "/templates", identity.Template)))
	}
	if strings.HasPrefix(path, "/cas") {
		if method == http.MethodGet && strings.HasSuffix(path, "/download") {
			return true
		}
		if method == http.MethodGet && (path == "/cas" || validDetailPath(path, "/cas", identity.CA)) {
			return true
		}
		return admin
	}
	if strings.HasPrefix(path, "/certificates") {
		if operator {
			return true
		}
		if method == http.MethodGet && (path == "/certificates" || path == "/certificates/validity" || validDetailPath(path, "/certificates", identity.Certificate) || validDownloadPath(path, "/certificates", identity.Certificate, "certificate") || validDownloadPath(path, "/certificates", identity.Certificate, "chain")) {
			return true
		}
		return false
	}
	return false
}

func validDetailPath(path, collection string, kind identity.ResourceType) bool {
	if !strings.HasPrefix(path, collection+"/") {
		return false
	}
	id := strings.TrimPrefix(path, collection+"/")
	return !strings.Contains(id, "/") && identity.Validate(id, kind)
}

func validDownloadPath(path, collection string, kind identity.ResourceType, download string) bool {
	suffix := "/download/" + download
	if !strings.HasSuffix(path, suffix) {
		return false
	}
	id := strings.TrimSuffix(strings.TrimPrefix(path, collection+"/"), suffix)
	return !strings.Contains(id, "/") && identity.Validate(id, kind)
}

func (o *oidcAuth) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		key := sha256.Sum256([]byte(c.Value))
		o.mu.Lock()
		delete(o.sessions, key)
		o.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", HttpOnly: true, Secure: strings.HasPrefix(o.cfg.OIDCRedirect, "https://"), SameSite: http.SameSiteLaxMode, MaxAge: -1})
	http.Redirect(w, r, "/auth/login", http.StatusSeeOther)
}
