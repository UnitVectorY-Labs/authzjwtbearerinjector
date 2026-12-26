package oauth

import (
	"encoding/base64"
	"encoding/json/v2"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/UnitVectorY-Labs/authzjwtbearerinjector/internal/config"
)

// createTestJWT creates a minimal JWT token with given claims for testing.
func createTestJWT(t *testing.T, claims map[string]any) string {
	t.Helper()
	header := map[string]string{"alg": "none", "typ": "JWT"}
	headerBytes, err := json.Marshal(header)
	if err != nil {
		t.Fatalf("failed to marshal test JWT header: %v", err)
	}
	payloadBytes, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("failed to marshal test JWT payload: %v", err)
	}
	return base64.RawURLEncoding.EncodeToString(headerBytes) + "." +
		base64.RawURLEncoding.EncodeToString(payloadBytes) + ".signature"
}

func TestExchangeJSONResponse(t *testing.T) {
	tests := []struct {
		name, body string
		wantErr    bool
	}{
		{"valid", `{"access_token":"token"}`, false},
		{"duplicate key", `{"access_token":"one","access_token":"two"}`, true},
		{"invalid UTF-8", "{\"access_token\":\"\xff\"}", true},
		{"trailing value", `{"access_token":"token"} {}`, true},
		{"case sensitive field", `{"Access_Token":"token"}`, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(tt.body)) }))
			defer server.Close()
			token, _, _, err := ExchangeJWTBearerForToken(config.Config{OauthTokenUrl: server.URL, OauthResponseField: "access_token"}, "jwt", nil)
			if (err != nil) != tt.wantErr {
				t.Fatalf("error = %v, want error %v", err, tt.wantErr)
			}
			if !tt.wantErr && token != "token" {
				t.Fatalf("token = %q", token)
			}
		})
	}
}

func TestExpirationClaimsJSON(t *testing.T) {
	for _, tt := range []struct {
		name, payload string
		valid         bool
	}{
		{"valid", `{"exp":2000000000,"iat":1900000000}`, true},
		{"duplicate", `{"exp":2000000000,"exp":2100000000,"iat":1900000000}`, false},
		{"invalid UTF-8", "{\"exp\":2000000000,\"x\":\"\xff\"}", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			before := time.Now()
			token := "header." + base64.RawURLEncoding.EncodeToString([]byte(tt.payload)) + ".signature"
			exp, iat := extractExpirationClaims(token)
			if tt.valid {
				if exp.Unix() != 2000000000 || iat.Unix() != 1900000000 {
					t.Fatalf("claims = %v, %v", exp, iat)
				}
			} else if exp.Before(before.Add(time.Hour)) || iat.Before(before) || exp.After(time.Now().Add(time.Hour)) || iat.After(time.Now()) {
				t.Fatalf("expected defaults, got %v, %v", exp, iat)
			}
		})
	}
}

func TestExchangeJWTBearerForToken_Success(t *testing.T) {
	now := time.Now()
	claims := map[string]any{
		"exp": float64(now.Add(1 * time.Hour).Unix()),
		"iat": float64(now.Unix()),
	}
	responseToken := createTestJWT(t, claims)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("expected POST method, got: %s", r.Method)
		}
		if r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
			t.Errorf("expected application/x-www-form-urlencoded, got: %s", r.Header.Get("Content-Type"))
		}
		if r.Header.Get("User-Agent") != "authzjwtbearerinjector" {
			t.Errorf("expected User-Agent authzjwtbearerinjector, got: %s", r.Header.Get("User-Agent"))
		}

		if err := r.ParseForm(); err != nil {
			t.Errorf("failed to parse form: %v", err)
		}
		if r.Form.Get("grant_type") != "urn:ietf:params:oauth:grant-type:jwt-bearer" {
			t.Errorf("unexpected grant_type: %s", r.Form.Get("grant_type"))
		}
		if r.Form.Get("assertion") != "test-jwt" {
			t.Errorf("expected assertion=test-jwt, got: %s", r.Form.Get("assertion"))
		}

		resp := map[string]any{
			"access_token": responseToken,
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.MarshalWrite(w, resp); err != nil {
			t.Errorf("failed to write JSON response: %v", err)
		}
	}))
	defer server.Close()

	cfg := config.Config{
		OauthTokenUrl:      server.URL,
		OauthResponseField: "access_token",
		OauthRequest: map[string]string{
			"grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
			"assertion":  "${{JWT}}",
		},
	}

	token, expiry, issuedAt, err := ExchangeJWTBearerForToken(cfg, "test-jwt", nil)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	if token != responseToken {
		t.Errorf("expected token %s, got: %s", responseToken, token)
	}
	if expiry.Unix() != now.Add(1*time.Hour).Unix() {
		t.Errorf("expected expiry %v, got: %v", now.Add(1*time.Hour).Unix(), expiry.Unix())
	}
	if issuedAt.Unix() != now.Unix() {
		t.Errorf("expected issuedAt %v, got: %v", now.Unix(), issuedAt.Unix())
	}
}

func TestExchangeJWTBearerForToken_NonOKStatus(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte("invalid_grant"))
	}))
	defer server.Close()

	cfg := config.Config{
		OauthTokenUrl:      server.URL,
		OauthResponseField: "access_token",
		OauthRequest:       map[string]string{},
	}

	_, _, _, err := ExchangeJWTBearerForToken(cfg, "test-jwt", nil)
	if err == nil {
		t.Fatal("expected error for non-200 response")
	}
	if !strings.Contains(err.Error(), "400") {
		t.Errorf("expected error to contain status code, got: %v", err)
	}
}

func TestExchangeJWTBearerForToken_MissingField(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		resp := map[string]any{
			"other_field": "value",
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.MarshalWrite(w, resp); err != nil {
			t.Errorf("failed to write JSON response: %v", err)
		}
	}))
	defer server.Close()

	cfg := config.Config{
		OauthTokenUrl:      server.URL,
		OauthResponseField: "access_token",
		OauthRequest:       map[string]string{},
	}

	_, _, _, err := ExchangeJWTBearerForToken(cfg, "test-jwt", nil)
	if err == nil {
		t.Fatal("expected error when response field is missing")
	}
	if !strings.Contains(err.Error(), "access_token") {
		t.Errorf("expected error to mention missing field, got: %v", err)
	}
}

func TestExchangeJWTBearerForToken_InvalidJSON(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("not-json"))
	}))
	defer server.Close()

	cfg := config.Config{
		OauthTokenUrl:      server.URL,
		OauthResponseField: "access_token",
		OauthRequest:       map[string]string{},
	}

	_, _, _, err := ExchangeJWTBearerForToken(cfg, "test-jwt", nil)
	if err == nil {
		t.Fatal("expected error for invalid JSON response")
	}
}

func TestExchangeJWTBearerForToken_MetadataOauthRequest(t *testing.T) {
	var receivedScope string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Errorf("failed to parse form: %v", err)
		}
		receivedScope = r.Form.Get("scope")

		now := time.Now()
		claims := map[string]any{
			"exp": float64(now.Add(1 * time.Hour).Unix()),
			"iat": float64(now.Unix()),
		}
		responseToken := createTestJWT(t, claims)
		resp := map[string]any{"access_token": responseToken}
		w.Header().Set("Content-Type", "application/json")
		if err := json.MarshalWrite(w, resp); err != nil {
			t.Errorf("failed to write JSON response: %v", err)
		}
	}))
	defer server.Close()

	cfg := config.Config{
		OauthTokenUrl:      server.URL,
		OauthResponseField: "access_token",
		OauthRequest: map[string]string{
			"grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
			"assertion":  "${{JWT}}",
		},
	}

	metadataOauth := map[string]string{
		"scope": "openid",
	}

	_, _, _, err := ExchangeJWTBearerForToken(cfg, "test-jwt", metadataOauth)
	if err != nil {
		t.Fatalf("expected no error, got: %v", err)
	}
	if receivedScope != "openid" {
		t.Errorf("expected scope=openid, got: %s", receivedScope)
	}
}

func TestExchangeJWTBearerForToken_InvalidURL(t *testing.T) {
	cfg := config.Config{
		OauthTokenUrl:      "http://127.0.0.1:99999/token",
		OauthResponseField: "access_token",
		OauthRequest:       map[string]string{},
	}

	_, _, _, err := ExchangeJWTBearerForToken(cfg, "test-jwt", nil)
	if err == nil {
		t.Fatal("expected error for invalid URL")
	}
}

func TestExtractExpirationClaims_ValidJWT(t *testing.T) {
	now := time.Now()
	expTime := now.Add(1 * time.Hour)
	claims := map[string]any{
		"exp": float64(expTime.Unix()),
		"iat": float64(now.Unix()),
	}
	token := createTestJWT(t, claims)

	exp, iat := extractExpirationClaims(token)

	if exp.Unix() != expTime.Unix() {
		t.Errorf("expected exp %v, got: %v", expTime.Unix(), exp.Unix())
	}
	if iat.Unix() != now.Unix() {
		t.Errorf("expected iat %v, got: %v", now.Unix(), iat.Unix())
	}
}

func TestExtractExpirationClaims_InvalidFormat(t *testing.T) {
	before := time.Now()
	exp, iat := extractExpirationClaims("not-a-jwt")
	after := time.Now()

	if exp.Before(before.Add(time.Hour)) || exp.After(after.Add(time.Hour)) {
		t.Errorf("expected default exp around now+1h, got: %v", exp)
	}
	if iat.Before(before) || iat.After(after) {
		t.Errorf("expected default iat around now, got: %v", iat)
	}
}

func TestExtractExpirationClaims_InvalidBase64(t *testing.T) {
	before := time.Now()
	exp, iat := extractExpirationClaims("header.!!!invalid!!!.signature")
	after := time.Now()

	if exp.Before(before.Add(time.Hour)) || exp.After(after.Add(time.Hour)) {
		t.Errorf("expected default exp around now+1h, got: %v", exp)
	}
	if iat.Before(before) || iat.After(after) {
		t.Errorf("expected default iat around now, got: %v", iat)
	}
}

func TestExtractExpirationClaims_InvalidJSON(t *testing.T) {
	invalidPayload := base64.RawURLEncoding.EncodeToString([]byte("not-json"))
	token := "header." + invalidPayload + ".signature"

	before := time.Now()
	exp, iat := extractExpirationClaims(token)
	after := time.Now()

	if exp.Before(before.Add(time.Hour)) || exp.After(after.Add(time.Hour)) {
		t.Errorf("expected default exp around now+1h, got: %v", exp)
	}
	if iat.Before(before) || iat.After(after) {
		t.Errorf("expected default iat around now, got: %v", iat)
	}
}

func TestExtractExpirationClaims_MissingClaims(t *testing.T) {
	// JWT with no exp or iat
	claims := map[string]any{
		"sub": "test",
	}
	token := createTestJWT(t, claims)

	before := time.Now()
	exp, iat := extractExpirationClaims(token)
	after := time.Now()

	if exp.Before(before.Add(time.Hour)) || exp.After(after.Add(time.Hour)) {
		t.Errorf("expected default exp around now+1h, got: %v", exp)
	}
	if iat.Before(before) || iat.After(after) {
		t.Errorf("expected default iat around now, got: %v", iat)
	}
}

func TestReplaceJwtVariables_JWT(t *testing.T) {
	result := replaceJwtVariables("${{JWT}}", "my-jwt-token")
	if result != "my-jwt-token" {
		t.Errorf("expected 'my-jwt-token', got: %s", result)
	}
}

func TestReplaceJwtVariables_UUID(t *testing.T) {
	result := replaceJwtVariables("${{UUID}}", "jwt")
	if result == "${{UUID}}" {
		t.Error("expected ${{UUID}} to be replaced")
	}
	if len(result) != 36 {
		t.Errorf("expected UUID length 36, got: %d", len(result))
	}
}

func TestReplaceJwtVariables_Both(t *testing.T) {
	result := replaceJwtVariables("jwt:${{JWT}}:${{UUID}}", "my-jwt")
	if !strings.HasPrefix(result, "jwt:my-jwt:") {
		t.Errorf("expected prefix 'jwt:my-jwt:', got: %s", result)
	}
	if strings.Contains(result, "${{JWT}}") || strings.Contains(result, "${{UUID}}") {
		t.Errorf("expected placeholders to be replaced, got: %s", result)
	}
}

func TestReplaceJwtVariables_NoReplacement(t *testing.T) {
	result := replaceJwtVariables("plain-value", "jwt")
	if result != "plain-value" {
		t.Errorf("expected 'plain-value', got: %s", result)
	}
}
