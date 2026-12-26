package cache

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json/v2"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	config "github.com/UnitVectorY-Labs/authzjwtbearerinjector/internal/config"
)

func TestHashClaims_ConsistentHashing(t *testing.T) {
	header := map[string]string{"kid": "key1"}
	payload := map[string]string{"iss": "issuer", "sub": "subject"}
	oauth := map[string]string{"grant_type": "jwt-bearer"}

	hash1 := hashClaims(header, payload, oauth)
	hash2 := hashClaims(header, payload, oauth)

	if hash1 != hash2 {
		t.Errorf("expected same hash for same input, got: %s and %s", hash1, hash2)
	}
}

func TestHashClaims_DifferentInputsDifferentHashes(t *testing.T) {
	header1 := map[string]string{"kid": "key1"}
	header2 := map[string]string{"kid": "key2"}
	payload := map[string]string{"iss": "issuer"}
	oauth := map[string]string{}

	hash1 := hashClaims(header1, payload, oauth)
	hash2 := hashClaims(header2, payload, oauth)

	if hash1 == hash2 {
		t.Error("expected different hashes for different inputs")
	}
}

func TestHashClaims_EmptyMaps(t *testing.T) {
	hash := hashClaims(map[string]string{}, map[string]string{}, map[string]string{})
	if hash == "" {
		t.Error("expected non-empty hash for empty maps")
	}
}

func TestHashClaims_NilMaps(t *testing.T) {
	hash := hashClaims(nil, nil, nil)
	if hash == "" {
		t.Error("expected non-empty hash for nil maps")
	}
}

func TestHashClaims_OrderIndependent(t *testing.T) {
	// Maps are inherently unordered, but the hash function sorts keys
	// so the hash should be the same regardless of insertion order
	payload1 := map[string]string{"a": "1", "b": "2", "c": "3"}
	payload2 := map[string]string{"c": "3", "a": "1", "b": "2"}

	hash1 := hashClaims(nil, payload1, nil)
	hash2 := hashClaims(nil, payload2, nil)

	if hash1 != hash2 {
		t.Errorf("expected same hash regardless of map order, got: %s and %s", hash1, hash2)
	}
}

func TestHashClaims_PrefixIsolation(t *testing.T) {
	// A key in header vs payload should produce different hashes
	// because the prefix "header_" vs "payload_" differentiates them
	header := map[string]string{"key": "value"}
	payload := map[string]string{"key": "value"}

	hashHeaderOnly := hashClaims(header, nil, nil)
	hashPayloadOnly := hashClaims(nil, payload, nil)

	if hashHeaderOnly == hashPayloadOnly {
		t.Error("expected different hashes for header vs payload with same key-value")
	}
}

func TestHashClaims_HexOutput(t *testing.T) {
	hash := hashClaims(map[string]string{"k": "v"}, nil, nil)
	// SHA-256 produces 64 hex characters
	if len(hash) != 64 {
		t.Errorf("expected 64 character hex hash, got %d characters: %s", len(hash), hash)
	}
}

func TestGetCachedToken_CachesWithinSoftExpiry(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("failed to generate RSA key: %v", err)
	}

	now := time.Now()
	payloadBytes, err := json.Marshal(map[string]any{
		"iat": now.Unix(),
		"exp": now.Add(1 * time.Hour).Unix(),
	})
	if err != nil {
		t.Fatalf("failed to marshal JWT payload: %v", err)
	}
	returnedToken := "hdr." + base64.RawURLEncoding.EncodeToString(payloadBytes) + ".sig"

	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if err := json.MarshalWrite(w, map[string]string{"access_token": returnedToken}); err != nil {
			t.Errorf("failed to write response: %v", err)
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
		SoftTokenLifetime: 0.5,
	}

	metaPayload := map[string]string{"test_case": t.Name()}
	cacheKey := hashClaims(nil, metaPayload, nil)
	t.Cleanup(func() { tokenCache.Delete(cacheKey) })

	tok1, err := GetCachedToken(cfg, key, nil, metaPayload, nil)
	if err != nil {
		t.Fatalf("first GetCachedToken failed: %v", err)
	}
	if tok1 != returnedToken {
		t.Fatalf("got token %q, want %q", tok1, returnedToken)
	}

	tok2, err := GetCachedToken(cfg, key, nil, metaPayload, nil)
	if err != nil {
		t.Fatalf("second GetCachedToken failed: %v", err)
	}
	if tok2 != returnedToken {
		t.Fatalf("got cached token %q, want %q", tok2, returnedToken)
	}
	if got := calls.Load(); got != 1 {
		t.Errorf("expected 1 OAuth request due to caching, got %d", got)
	}
}
