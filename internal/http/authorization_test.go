package httpapp

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/camguise/sygnetra/internal/config"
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
		{user.ReadOnly, http.MethodGet, "/certificates/cert_aaaaaaaaaaaaaaaaaaaaaa/download/key", false},
		{user.Operator, http.MethodPost, "/certificates/create", true},
		{user.Operator, http.MethodPost, "/cas/create", false},
		{user.Operator, http.MethodGet, "/cas/new", false},
		{user.Operator, http.MethodGet, "/templates", true},
		{user.Operator, http.MethodGet, "/templates/new", false},
		{user.Operator, http.MethodPost, "/templates/save", false},
		{user.ReadOnly, http.MethodGet, "/certificates/new", false},
		{user.ReadOnly, http.MethodGet, "/certificates/import", false},
		{user.Administrator, http.MethodPost, "/administration/settings", true},
	}
	for _, tc := range cases {
		r := httptest.NewRequest(tc.method, tc.path, nil)
		if got := allowed(r, tc.role); got != tc.want {
			t.Errorf("allowed(%s,%s,%s)=%v; want %v", tc.role, tc.method, tc.path, got, tc.want)
		}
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
	token := &oidc.IDToken{Issuer: "https://accounts.google.com", Audience: []string{"client"}, Nonce: "nonce", Expiry: now.Add(time.Minute), IssuedAt: now}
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
