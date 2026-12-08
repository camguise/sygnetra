package httpapp

import (
	"crypto/sha256"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/camguise/sygnetra/internal/config"
	"github.com/camguise/sygnetra/internal/storage"
	"github.com/camguise/sygnetra/internal/user"
	"github.com/coreos/go-oidc/v3/oidc"
)

func TestBuiltInRoleAuthorization(t *testing.T) {
	cases := []struct {
		role         user.Role
		method, path string
		want         bool
	}{
		{user.ReadOnly, http.MethodGet, "/certificates", true},
		{user.ReadOnly, http.MethodPost, "/certificates/create", false},
		{user.ReadOnly, http.MethodPost, "/certificates/import", false},
		{user.ReadOnly, http.MethodGet, "/certificates/cert_aaaaaaaaaaaaaaaaaaaaaa/download/key", false},
		{user.Operator, http.MethodPost, "/certificates/create", true},
		{user.Operator, http.MethodPost, "/certificates/import", true}, // Existing CA imports remain available; handler guards CA creation.
		{user.Operator, http.MethodPost, "/cas/create", false},
		{user.Operator, http.MethodPost, "/cas/import", false},
		{user.Operator, http.MethodGet, "/cas/new", false},
		{user.Operator, http.MethodGet, "/templates", true},
		{user.Operator, http.MethodGet, "/templates/new", false},
		{user.Operator, http.MethodPost, "/templates/save", false},
		{user.ReadOnly, http.MethodGet, "/certificates/new", false},
		{user.ReadOnly, http.MethodGet, "/certificates/import", false},
		{user.Administrator, http.MethodPost, "/administration/settings", true},
		{user.Administrator, http.MethodPost, "/cas/create", true},
		{user.Administrator, http.MethodPost, "/cas/import", true},
	}
	for _, tc := range cases {
		r := httptest.NewRequest(tc.method, tc.path, nil)
		if got := allowed(r, tc.role); got != tc.want {
			t.Errorf("allowed(%s,%s,%s)=%v; want %v", tc.role, tc.method, tc.path, got, tc.want)
		}
	}
}

func TestLogoutAuthorizationCSRFAndSessionInvalidation(t *testing.T) {
	for _, role := range []user.Role{user.Administrator, user.Operator, user.ReadOnly} {
		t.Run(string(role), func(t *testing.T) {
			root := t.TempDir()
			if err := storage.Initialize(root); err != nil {
				t.Fatal(err)
			}
			users := user.NewStore(root)
			record, err := users.Create("person@example.com", role)
			if err != nil {
				t.Fatal(err)
			}
			record, err = users.Authenticate("issuer", string(role), record.Email)
			if err != nil {
				t.Fatal(err)
			}
			csrf := "test-csrf-token"
			sessionID := "test-session-id"
			key := sha256.Sum256([]byte(sessionID))
			o := &oidcAuth{cfg: config.Config{OIDCRedirect: "https://sygnetra.example/auth/callback"}, users: users, logger: slog.New(slog.NewTextHandler(io.Discard, nil)), sessions: map[[32]byte]session{key: {User: record, CSRF: csrf, Expires: time.Now().Add(time.Hour)}}}
			next := http.HandlerFunc(o.logout)
			h := o.middleware(csrfMiddleware(o.logger, next))
			request := func(token, origin string) *httptest.ResponseRecorder {
				form := url.Values{"csrf_token": {token}}
				r := httptest.NewRequest(http.MethodPost, "/auth/logout", strings.NewReader(form.Encode()))
				r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				r.Header.Set("Origin", origin)
				r.AddCookie(&http.Cookie{Name: sessionCookie, Value: sessionID})
				r.AddCookie(&http.Cookie{Name: "sygnetra_csrf", Value: "csrf-cookie"})
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				return w
			}
			if rejected := request("wrong", "http://example.com"); rejected.Code != http.StatusForbidden {
				t.Fatalf("invalid CSRF status=%d", rejected.Code)
			}
			if rejected := request(csrf, "https://attacker.invalid"); rejected.Code != http.StatusForbidden {
				t.Fatalf("invalid Origin status=%d", rejected.Code)
			}
			response := request(csrf, "http://example.com")
			if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/auth/login" {
				t.Fatalf("logout response=%d location=%q", response.Code, response.Header().Get("Location"))
			}
			if _, ok := o.sessions[key]; ok {
				t.Fatal("server-side session remains after logout")
			}
			var cleared *http.Cookie
			for _, c := range response.Result().Cookies() {
				if c.Name == sessionCookie {
					cleared = c
				}
			}
			if cleared == nil || cleared.Value != "" || cleared.Path != "/" || !cleared.HttpOnly || !cleared.Secure || cleared.SameSite != http.SameSiteLaxMode || cleared.MaxAge >= 0 {
				t.Fatalf("session cookie not correctly cleared: %+v", cleared)
			}
			staleForm := url.Values{"csrf_token": {"csrf-cookie"}}
			stale := httptest.NewRequest(http.MethodPost, "/auth/logout", strings.NewReader(staleForm.Encode()))
			stale.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			stale.AddCookie(&http.Cookie{Name: sessionCookie, Value: sessionID})
			stale.AddCookie(&http.Cookie{Name: "sygnetra_csrf", Value: "csrf-cookie"})
			staleResponse := httptest.NewRecorder()
			h.ServeHTTP(staleResponse, stale)
			if staleResponse.Code != http.StatusSeeOther {
				t.Fatalf("logout with invalidated session status=%d", staleResponse.Code)
			}
		})
	}
}

func TestCSRFCookieSecureWhenHTTPSIsTerminatedByProxy(t *testing.T) {
	app := &application{oidc: &oidcAuth{cfg: config.Config{OIDCRedirect: "https://sygnetra.example/auth/callback"}}}
	recorder := httptest.NewRecorder()
	app.csrfToken(recorder, httptest.NewRequest(http.MethodGet, "http://internal:8080/", nil))
	for _, cookie := range recorder.Result().Cookies() {
		if cookie.Name == "sygnetra_csrf" {
			if !cookie.Secure {
				t.Fatal("CSRF cookie is not Secure for an HTTPS deployment")
			}
			return
		}
	}
	t.Fatal("CSRF cookie was not set")
}

func TestEmailMatchesConfiguredOIDCDomain(t *testing.T) {
	for _, tc := range []struct {
		email, domain string
		want          bool
	}{
		{"person@example.com", "example.com", true},
		{"person@sub.example.com", "example.com", false},
		{"person@other.com", "example.com", false},
		{"person@example.com", "", true},
		{"not-an-email", "example.com", false},
	} {
		if got := emailMatchesDomain(tc.email, tc.domain); got != tc.want {
			t.Errorf("emailMatchesDomain(%q,%q)=%v, want %v", tc.email, tc.domain, got, tc.want)
		}
	}
}

func TestValidTokenClaimsRejectsIdentityAndTimeMismatches(t *testing.T) {
	now := time.Now()
	token := &oidc.IDToken{Issuer: "https://accounts.google.com", Subject: "subject", Audience: []string{"client"}, Nonce: "nonce", Expiry: now.Add(time.Minute), IssuedAt: now}
	claims := oidcClaims{Nonce: "nonce", Email: "person@example.com", EmailVerified: true}
	if !validTokenClaims(token, claims, "https://accounts.google.com", "client", "nonce", now) {
		t.Fatal("valid claims were rejected")
	}
	cases := []struct {
		name   string
		mutate func(*oidc.IDToken, *oidcClaims)
	}{
		{"issuer", func(t *oidc.IDToken, _ *oidcClaims) { t.Issuer = "https://other.example" }},
		{"audience", func(t *oidc.IDToken, _ *oidcClaims) { t.Audience = []string{"other"} }},
		{"nonce", func(_ *oidc.IDToken, c *oidcClaims) { c.Nonce = "other" }},
		{"unverified email", func(_ *oidc.IDToken, c *oidcClaims) { c.EmailVerified = false }},
		{"expired", func(t *oidc.IDToken, _ *oidcClaims) { t.Expiry = now }},
		{"missing issue time", func(t *oidc.IDToken, _ *oidcClaims) { t.IssuedAt = time.Time{} }},
		{"future issue time", func(t *oidc.IDToken, _ *oidcClaims) { t.IssuedAt = now.Add(2 * time.Minute) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			changed := *token
			changedClaims := claims
			tc.mutate(&changed, &changedClaims)
			if validTokenClaims(&changed, changedClaims, "https://accounts.google.com", "client", "nonce", now) {
				t.Fatal("invalid claims accepted")
			}
		})
	}
}
