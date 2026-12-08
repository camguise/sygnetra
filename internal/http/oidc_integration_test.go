package httpapp

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/camguise/sygnetra/internal/config"
	"github.com/camguise/sygnetra/internal/storage"
	"github.com/camguise/sygnetra/internal/user"
)

// localOIDCProvider implements only the endpoints needed for an authorization
// code flow. Its signing key and all provider state are test-local.
type localOIDCProvider struct {
	mu           sync.Mutex
	server       *httptest.Server
	key          *rsa.PrivateKey
	keyID        string
	codes        map[string]url.Values
	settings     map[string]string
	lastAuth     url.Values
	lastCallback string
}

func newLocalOIDCProvider(t *testing.T) *localOIDCProvider {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p := &localOIDCProvider{key: key, keyID: "test-key", codes: map[string]url.Values{}, settings: map[string]string{}}
	mux := http.NewServeMux()
	providerListener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p.server = httptest.NewUnstartedServer(mux)
	p.server.Listener = providerListener
	p.server.Start()
	t.Cleanup(p.server.Close)
	issuer := p.server.URL
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		if p.setting("discovery_error") != "" {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		writeJSON(w, map[string]any{"issuer": issuer, "authorization_endpoint": issuer + "/authorize", "token_endpoint": issuer + "/token", "jwks_uri": issuer + "/jwks", "response_types_supported": []string{"code"}, "subject_types_supported": []string{"public"}, "id_token_signing_alg_values_supported": []string{"RS256"}})
	})
	mux.HandleFunc("/authorize", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad request", 400)
			return
		}
		if p.setting("auth_error") != "" {
			u, _ := url.Parse(r.Form.Get("redirect_uri"))
			q := u.Query()
			q.Set("state", r.Form.Get("state"))
			q.Set("error", p.setting("auth_error"))
			u.RawQuery = q.Encode()
			http.Redirect(w, r, u.String(), http.StatusSeeOther)
			return
		}
		code, err := randomToken(18)
		if err != nil {
			http.Error(w, "unavailable", 500)
			return
		}
		p.mu.Lock()
		p.codes[code] = r.Form
		p.lastAuth = r.Form
		p.mu.Unlock()
		u, err := url.Parse(r.Form.Get("redirect_uri"))
		if err != nil {
			http.Error(w, "bad redirect", 400)
			return
		}
		q := u.Query()
		q.Set("code", code)
		q.Set("state", r.Form.Get("state"))
		if p.setting("bad_state") != "" {
			q.Set("state", "incorrect-state")
		}
		u.RawQuery = q.Encode()
		p.mu.Lock()
		p.lastCallback = u.String()
		p.mu.Unlock()
		http.Redirect(w, r, u.String(), http.StatusSeeOther)
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if p.setting("token_error") != "" {
			http.Error(w, "provider error", http.StatusBadGateway)
			return
		}
		if delay := p.setting("token_delay"); delay != "" {
			time.Sleep(200 * time.Millisecond)
		}
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad request", 400)
			return
		}
		p.mu.Lock()
		auth, ok := p.codes[r.Form.Get("code")]
		delete(p.codes, r.Form.Get("code"))
		p.mu.Unlock()
		if !ok || auth.Get("code_challenge_method") != "S256" || !matchesChallenge(r.Form.Get("code_verifier"), auth.Get("code_challenge")) {
			http.Error(w, "invalid code or PKCE", http.StatusBadRequest)
			return
		}
		if p.setting("invalid_response") != "" {
			_, _ = io.WriteString(w, `{"access_token":`)
			return
		}
		token, err := p.idToken(auth)
		if err != nil {
			http.Error(w, "signing failed", 500)
			return
		}
		writeJSON(w, map[string]any{"access_token": "test-access-token", "token_type": "Bearer", "expires_in": 300, "id_token": token})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		if p.setting("jwks_error") != "" {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		writeJSON(w, map[string]any{"keys": []any{map[string]string{"kty": "RSA", "use": "sig", "alg": "RS256", "kid": p.keyID, "n": base64.RawURLEncoding.EncodeToString(p.key.PublicKey.N.Bytes()), "e": "AQAB"}}})
	})
	return p
}

func (p *localOIDCProvider) setting(k string) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.settings[k]
}
func (p *localOIDCProvider) set(k, v string) { p.mu.Lock(); defer p.mu.Unlock(); p.settings[k] = v }

func (p *localOIDCProvider) idToken(auth url.Values) (string, error) {
	now := time.Now().UTC()
	claims := map[string]any{"iss": p.server.URL, "sub": "subject-1", "aud": "test-client", "exp": now.Add(5 * time.Minute).Unix(), "iat": now.Unix(), "nonce": auth.Get("nonce"), "email": "person@example.com", "email_verified": true}
	p.mu.Lock()
	for k, v := range p.settings {
		if !strings.HasPrefix(k, "claim_") {
			continue
		}
		name := strings.TrimPrefix(k, "claim_")
		if v == "__missing__" {
			delete(claims, name)
			continue
		}
		if name == "exp" && v == "expired" {
			claims[name] = now.Add(-time.Minute).Unix()
			continue
		}
		if name == "iat" && v == "future" {
			claims[name] = now.Add(2 * time.Minute).Unix()
			continue
		}
		claims[name] = v
	}
	key, kid, alg := p.key, p.keyID, p.settingLocked("algorithm")
	if alg == "" {
		alg = "RS256"
	}
	if p.settingLocked("unknown_kid") != "" {
		kid = "unknown-key"
	}
	p.mu.Unlock()
	header, _ := json.Marshal(map[string]string{"alg": alg, "typ": "JWT", "kid": kid})
	body, _ := json.Marshal(claims)
	unsigned := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(body)
	digest := sha256.Sum256([]byte(unsigned))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		return "", err
	}
	encodedSignature := base64.RawURLEncoding.EncodeToString(sig)
	if p.setting("bad_signature") != "" {
		encodedSignature = base64.RawURLEncoding.EncodeToString(make([]byte, len(sig)))
	}
	return unsigned + "." + encodedSignature, nil
}

func (p *localOIDCProvider) settingLocked(k string) string { return p.settings[k] }
func matchesChallenge(verifier, challenge string) bool {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:]) == challenge
}
func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func TestOIDCFullHTTPLoginAndAuthorizationRequest(t *testing.T) {
	p := newLocalOIDCProvider(t)
	_, server, client, users, preprovisioned := oidcTestApp(t, p, "")
	loginPage, err := client.Get(server.URL + "/certificates")
	if err != nil {
		t.Fatal(err)
	}
	_ = loginPage.Body.Close()
	if loginPage.Request.URL.Path != "/auth/login" {
		t.Fatalf("protected request did not redirect to login: %s", loginPage.Request.URL)
	}
	resp, err := client.Get(server.URL + "/auth/start")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.Request.URL.Path != "/" {
		t.Fatalf("successful login ended at %s", resp.Request.URL)
	}
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("protected page status=%d body=%s", resp.StatusCode, b)
	}
	bound, err := users.Get(preprovisioned.ID)
	if err != nil || bound.Issuer != p.server.URL || bound.Subject != "subject-1" {
		t.Fatalf("identity not bound: %+v, %v", bound, err)
	}
	if sessionCookieCapture == nil || !sessionCookieCapture.HttpOnly || sessionCookieCapture.Secure || sessionCookieCapture.SameSite != http.SameSiteLaxMode || sessionCookieCapture.Path != "/" {
		t.Fatalf("unexpected session cookie: %+v", sessionCookieCapture)
	}
	p.mu.Lock()
	auth := p.lastAuth
	p.mu.Unlock()
	if auth.Get("client_id") != "test-client" || auth.Get("redirect_uri") != server.URL+"/auth/callback" || auth.Get("scope") != "openid email profile" || auth.Get("response_type") != "code" || auth.Get("nonce") == "" || auth.Get("state") == "" || auth.Get("code_challenge_method") != "S256" || auth.Get("code_challenge") == "" {
		t.Fatalf("authorization request missing expected parameters: %v", auth)
	}
	p.mu.Lock()
	replayedCallback := p.lastCallback
	p.mu.Unlock()
	replay, err := client.Get(replayedCallback)
	if err != nil {
		t.Fatal(err)
	}
	_ = replay.Body.Close()
	if replay.StatusCode != http.StatusUnauthorized {
		t.Fatalf("replayed callback status=%d", replay.StatusCode)
	}
}

func TestOIDCHTTPRejectsInvalidAuthenticationOutcomes(t *testing.T) {
	cases := []struct {
		name, setting, value, domain string
		wantStatus                   int
	}{
		{"wrong state", "bad_state", "yes", "", http.StatusUnauthorized},
		{"invalid signature", "bad_signature", "yes", "", http.StatusUnauthorized},
		{"unknown signing key", "unknown_kid", "yes", "", http.StatusUnauthorized},
		{"wrong issuer", "claim_iss", "http://wrong-issuer.invalid", "", http.StatusUnauthorized},
		{"wrong audience", "claim_aud", "wrong-client", "", http.StatusUnauthorized},
		{"expired token", "claim_exp", "expired", "", http.StatusUnauthorized},
		{"future token", "claim_iat", "future", "", http.StatusUnauthorized},
		{"wrong nonce", "claim_nonce", "wrong-nonce", "", http.StatusUnauthorized},
		{"missing email", "claim_email", "__missing__", "", http.StatusUnauthorized},
		{"unverified email", "claim_email_verified", "false", "", http.StatusUnauthorized},
		{"missing subject", "claim_sub", "__missing__", "", http.StatusUnauthorized},
		{"unsupported algorithm", "algorithm", "HS256", "", http.StatusUnauthorized},
		{"token endpoint error", "token_error", "yes", "", http.StatusUnauthorized},
		{"JWKS endpoint error", "jwks_error", "yes", "", http.StatusUnauthorized},
		{"malformed token response", "invalid_response", "yes", "", http.StatusUnauthorized},
		{"domain mismatch", "claim_email", "person@elsewhere.invalid", "example.com", http.StatusForbidden},
		{"unprovisioned user", "claim_email", "unknown@example.com", "", http.StatusForbidden},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := newLocalOIDCProvider(t)
			p.set(tc.setting, tc.value)
			_, server, client, users, record := oidcTestApp(t, p, tc.domain)
			_, err := client.Get(server.URL + "/certificates")
			if err != nil {
				t.Fatal(err)
			}
			login, err := client.Get(server.URL + "/auth/login")
			if err != nil {
				t.Fatal(err)
			}
			_ = login.Body.Close()
			resp, err := client.Get(server.URL + "/auth/start")
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != tc.wantStatus {
				body, _ := io.ReadAll(resp.Body)
				t.Fatalf("status=%d want=%d body=%s", resp.StatusCode, tc.wantStatus, body)
			}
			persisted, err := users.Get(record.ID)
			if err != nil {
				t.Fatal(err)
			}
			if persisted.IdentityBound() {
				t.Fatalf("failed login partially bound identity: %+v", persisted)
			}
			for _, c := range clientCookiesFromJar(client, server.URL) {
				if c.Name == sessionCookieName {
					t.Fatalf("failed login created session cookie: %+v", c)
				}
			}
		})
	}
}

func TestOIDCDiscoveryFailureStopsHandlerSetup(t *testing.T) {
	p := newLocalOIDCProvider(t)
	p.set("discovery_error", "yes")
	root := t.TempDir()
	if err := storage.Initialize(root); err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{ListenAddress: "127.0.0.1:8080", DataDir: root, OIDCIssuer: p.server.URL, OIDCClientID: "test-client", OIDCSecret: "test-secret", OIDCRedirect: "http://127.0.0.1:8080/auth/callback"}
	if _, err := NewHandlerWithConfig(slog.New(slog.NewTextHandler(io.Discard, nil)), cfg, config.DefaultSettings()); err == nil {
		t.Fatal("handler accepted unavailable discovery endpoint")
	}
}

const sessionCookieName = "sygnetra_session"

var sessionCookieCapture *http.Cookie

func oidcTestApp(t *testing.T, p *localOIDCProvider, domain string) (string, *httptest.Server, *http.Client, *user.Store, user.Record) {
	t.Helper()
	root := t.TempDir()
	if err := storage.Initialize(root); err != nil {
		t.Fatal(err)
	}
	users := user.NewStore(root)
	record, err := users.Create("person@example.com", user.Administrator)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	callback := "http://" + listener.Addr().String() + "/auth/callback"
	cfg := config.Config{ListenAddress: listener.Addr().String(), DataDir: root, OIDCIssuer: p.server.URL, OIDCClientID: "test-client", OIDCSecret: "test-secret", OIDCRedirect: callback, OIDCDomain: domain}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	h, err := NewHandlerWithConfig(logger, cfg, config.DefaultSettings())
	if err != nil {
		listener.Close()
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(h)
	server.Listener = listener
	server.Start()
	t.Cleanup(server.Close)
	client := server.Client()
	jar, err := cookiejar.New(nil)
	if err != nil {
		listener.Close()
		t.Fatal(err)
	}
	client.Jar = jar
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if req.Response != nil && req.Response.Request != nil && req.Response.Request.URL.Path == "/auth/callback" {
			for _, c := range req.Response.Cookies() {
				if c.Name == sessionCookieName {
					copied := *c
					sessionCookieCapture = &copied
				}
			}
		}
		if len(via) > 10 {
			return fmt.Errorf("too many redirects")
		}
		return nil
	}
	return root, server, client, users, record
}

func clientCookiesFromJar(client *http.Client, rawURL string) []*http.Cookie {
	u, _ := url.Parse(rawURL)
	return client.Jar.Cookies(u)
}
