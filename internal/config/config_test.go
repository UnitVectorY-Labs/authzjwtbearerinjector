package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// clearConfigEnvVars removes all environment variables that affect config
// and restores any originally set values when the test finishes.
func clearConfigEnvVars(t *testing.T) {
	t.Helper()

	keysToClear := map[string]struct{}{
		envConfigFilePath:      {},
		envPrivateKey:          {},
		envOauth2TokenURL:      {},
		envOauth2ResponseField: {},
		envSoftTokenLifetime:   {},
		"DEBUG":                {},
	}

	for _, e := range os.Environ() {
		key, _, _ := strings.Cut(e, "=")
		if strings.HasPrefix(key, envTokenHeaderPrefix) ||
			strings.HasPrefix(key, envTokenPayloadPrefix) ||
			strings.HasPrefix(key, envOauthRequestPrefix) {
			keysToClear[key] = struct{}{}
		}
	}

	for key := range keysToClear {
		if orig, ok := os.LookupEnv(key); ok {
			t.Cleanup(func() { _ = os.Setenv(key, orig) })
		} else {
			t.Cleanup(func() { _ = os.Unsetenv(key) })
		}
		if err := os.Unsetenv(key); err != nil {
			t.Fatalf("failed to unset %s: %v", key, err)
		}
	}
}

func writeTempConfigFile(t *testing.T, yamlContent string) string {
	t.Helper()
	configPath := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(configPath, []byte(yamlContent), 0600); err != nil {
		t.Fatalf("failed to write config file: %v", err)
	}
	return configPath
}

func TestOverrideValueWithEnvVar_EnvSet(t *testing.T) {
	t.Setenv("TEST_OVERRIDE_VAR", "env-value")

	result := overrideValueWithEnvVar("original", "TEST_OVERRIDE_VAR")
	if result != "env-value" {
		t.Errorf("expected 'env-value', got: %s", result)
	}
}

func TestOverrideValueWithEnvVar_EnvNotSet(t *testing.T) {
	if err := os.Unsetenv("TEST_OVERRIDE_VAR_MISSING"); err != nil {
		t.Fatalf("failed to unset env var: %v", err)
	}

	result := overrideValueWithEnvVar("original", "TEST_OVERRIDE_VAR_MISSING")
	if result != "original" {
		t.Errorf("expected 'original', got: %s", result)
	}
}

func TestOverrideValueWithEnvVar_EmptyEnv(t *testing.T) {
	t.Setenv("TEST_OVERRIDE_VAR_EMPTY", "")

	result := overrideValueWithEnvVar("original", "TEST_OVERRIDE_VAR_EMPTY")
	if result != "original" {
		t.Errorf("expected 'original' for empty env var, got: %s", result)
	}
}

func TestNewConfig_FromYAMLFile(t *testing.T) {
	configPath := writeTempConfigFile(t, `
private_key: "test-private-key"
oauth_token_url: "https://oauth.example.com/token"
oauth_response_field: "access_token"
token_header:
  kid: "yaml-kid"
token_payload:
  iss: "yaml-issuer"
  sub: "yaml-subject"
oauth_request:
  grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer"
soft_token_lifetime: 0.75
`)

	clearConfigEnvVars(t)
	t.Setenv(envConfigFilePath, configPath)

	cfg := NewConfig()

	if cfg.PrivateKey != "test-private-key" {
		t.Errorf("expected private_key 'test-private-key', got: %s", cfg.PrivateKey)
	}
	if cfg.OauthTokenUrl != "https://oauth.example.com/token" {
		t.Errorf("expected oauth_token_url, got: %s", cfg.OauthTokenUrl)
	}
	if cfg.OauthResponseField != "access_token" {
		t.Errorf("expected oauth_response_field 'access_token', got: %s", cfg.OauthResponseField)
	}
	if cfg.TokenHeader["kid"] != "yaml-kid" {
		t.Errorf("expected token_header kid 'yaml-kid', got: %s", cfg.TokenHeader["kid"])
	}
	if cfg.TokenPayload["iss"] != "yaml-issuer" {
		t.Errorf("expected token_payload iss 'yaml-issuer', got: %s", cfg.TokenPayload["iss"])
	}
	if cfg.OauthRequest["grant_type"] != "urn:ietf:params:oauth:grant-type:jwt-bearer" {
		t.Errorf("expected oauth_request grant_type, got: %s", cfg.OauthRequest["grant_type"])
	}
	if cfg.SoftTokenLifetime != 0.75 {
		t.Errorf("expected soft_token_lifetime 0.75, got: %f", cfg.SoftTokenLifetime)
	}
}

func TestNewConfig_EnvVarsOverrideYAML(t *testing.T) {
	configPath := writeTempConfigFile(t, `
private_key: "yaml-key"
oauth_token_url: "https://yaml.example.com/token"
oauth_response_field: "yaml_field"
`)

	clearConfigEnvVars(t)
	t.Setenv(envConfigFilePath, configPath)
	t.Setenv(envPrivateKey, "env-key")
	t.Setenv(envOauth2TokenURL, "https://env.example.com/token")
	t.Setenv(envOauth2ResponseField, "env_field")

	cfg := NewConfig()

	if cfg.PrivateKey != "env-key" {
		t.Errorf("expected env var to override private_key, got: %s", cfg.PrivateKey)
	}
	if cfg.OauthTokenUrl != "https://env.example.com/token" {
		t.Errorf("expected env var to override oauth_token_url, got: %s", cfg.OauthTokenUrl)
	}
	if cfg.OauthResponseField != "env_field" {
		t.Errorf("expected env var to override oauth_response_field, got: %s", cfg.OauthResponseField)
	}
}

func TestNewConfig_EnvVarPrefixes(t *testing.T) {
	configPath := writeTempConfigFile(t, `
private_key: "test-key"
oauth_token_url: "https://example.com/token"
oauth_response_field: "access_token"
`)

	clearConfigEnvVars(t)
	t.Setenv(envConfigFilePath, configPath)
	t.Setenv("TOKEN_HEADER_kid", "env-kid")
	t.Setenv("TOKEN_PAYLOAD_iss", "env-issuer")
	t.Setenv("OAUTH_REQUEST_scope", "openid")

	cfg := NewConfig()

	if cfg.TokenHeader["kid"] != "env-kid" {
		t.Errorf("expected TOKEN_HEADER_kid='env-kid', got: %s", cfg.TokenHeader["kid"])
	}
	if cfg.TokenPayload["iss"] != "env-issuer" {
		t.Errorf("expected TOKEN_PAYLOAD_iss='env-issuer', got: %s", cfg.TokenPayload["iss"])
	}
	if cfg.OauthRequest["scope"] != "openid" {
		t.Errorf("expected OAUTH_REQUEST_scope='openid', got: %s", cfg.OauthRequest["scope"])
	}
}

func TestNewConfig_SoftTokenLifetimeDefault(t *testing.T) {
	configPath := writeTempConfigFile(t, `
private_key: "test-key"
oauth_token_url: "https://example.com/token"
oauth_response_field: "access_token"
`)

	clearConfigEnvVars(t)
	t.Setenv(envConfigFilePath, configPath)

	cfg := NewConfig()

	if cfg.SoftTokenLifetime != 0.5 {
		t.Errorf("expected default soft_token_lifetime 0.5, got: %f", cfg.SoftTokenLifetime)
	}
}

func TestNewConfig_SoftTokenLifetimeFromEnv(t *testing.T) {
	configPath := writeTempConfigFile(t, `
private_key: "test-key"
oauth_token_url: "https://example.com/token"
oauth_response_field: "access_token"
`)

	clearConfigEnvVars(t)
	t.Setenv(envConfigFilePath, configPath)
	t.Setenv(envSoftTokenLifetime, "0.8")

	cfg := NewConfig()

	if cfg.SoftTokenLifetime != 0.8 {
		t.Errorf("expected soft_token_lifetime 0.8, got: %.17g", cfg.SoftTokenLifetime)
	}
}

func TestNewConfig_SoftTokenLifetimeOutOfRange(t *testing.T) {
	configPath := writeTempConfigFile(t, `
private_key: "test-key"
oauth_token_url: "https://example.com/token"
oauth_response_field: "access_token"
soft_token_lifetime: 1.5
`)

	clearConfigEnvVars(t)
	t.Setenv(envConfigFilePath, configPath)

	cfg := NewConfig()

	// Out of range values (< 0 or > 1) should be reset to 0.5
	if cfg.SoftTokenLifetime != 0.5 {
		t.Errorf("expected soft_token_lifetime reset to 0.5 for out of range, got: %f", cfg.SoftTokenLifetime)
	}
}

func TestNewConfig_SoftTokenLifetimeNegative(t *testing.T) {
	configPath := writeTempConfigFile(t, `
private_key: "test-key"
oauth_token_url: "https://example.com/token"
oauth_response_field: "access_token"
`)

	clearConfigEnvVars(t)
	t.Setenv(envConfigFilePath, configPath)
	t.Setenv(envSoftTokenLifetime, "-0.5")

	cfg := NewConfig()

	// Negative values should be reset to 0.5
	if cfg.SoftTokenLifetime != 0.5 {
		t.Errorf("expected soft_token_lifetime reset to 0.5, got: %f", cfg.SoftTokenLifetime)
	}
}

func TestNewConfig_SoftTokenLifetimeNaN(t *testing.T) {
	configPath := writeTempConfigFile(t, `
private_key: "test-key"
oauth_token_url: "https://example.com/token"
oauth_response_field: "access_token"
`)

	clearConfigEnvVars(t)
	t.Setenv(envConfigFilePath, configPath)
	t.Setenv(envSoftTokenLifetime, "NaN")

	cfg := NewConfig()

	// NaN should be reset to 0.5
	if cfg.SoftTokenLifetime != 0.5 {
		t.Errorf("expected soft_token_lifetime reset to 0.5 for NaN, got: %f", cfg.SoftTokenLifetime)
	}
}

func TestNewConfig_NoConfigFile(t *testing.T) {
	clearConfigEnvVars(t)
	t.Setenv(envConfigFilePath, filepath.Join(t.TempDir(), "nonexistent.yaml"))
	t.Setenv(envPrivateKey, "test-key")
	t.Setenv(envOauth2TokenURL, "https://example.com/token")
	t.Setenv(envOauth2ResponseField, "access_token")

	cfg := NewConfig()

	if cfg.PrivateKey != "test-key" {
		t.Errorf("expected private_key from env, got: %s", cfg.PrivateKey)
	}
}

func TestNewConfig_SoftTokenLifetimeInvalidParse(t *testing.T) {
	configPath := writeTempConfigFile(t, `
private_key: "test-key"
oauth_token_url: "https://example.com/token"
oauth_response_field: "access_token"
`)

	clearConfigEnvVars(t)
	t.Setenv(envConfigFilePath, configPath)
	t.Setenv(envSoftTokenLifetime, "not-a-number")

	cfg := NewConfig()

	// Invalid parse should keep default 0.5
	if cfg.SoftTokenLifetime != 0.5 {
		t.Errorf("expected soft_token_lifetime 0.5 for invalid parse, got: %f", cfg.SoftTokenLifetime)
	}
}

func TestNewConfig_SoftTokenLifetimeInvalidParsePreservesYAML(t *testing.T) {
	configPath := writeTempConfigFile(t, `
private_key: "test-key"
oauth_token_url: "https://example.com/token"
oauth_response_field: "access_token"
soft_token_lifetime: 0.75
`)

	clearConfigEnvVars(t)
	t.Setenv(envConfigFilePath, configPath)
	t.Setenv(envSoftTokenLifetime, "not-a-number")

	cfg := NewConfig()

	// Invalid env var should preserve YAML value
	if cfg.SoftTokenLifetime != 0.75 {
		t.Errorf("expected soft_token_lifetime 0.75 for invalid env parse, got: %f", cfg.SoftTokenLifetime)
	}
}

func TestNewConfig_SoftTokenLifetimeBoundary(t *testing.T) {
	tests := []struct {
		name     string
		value    string
		expected float64
	}{
		{"zero", "0", 0.0},
		{"one", "1", 1.0},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			configPath := writeTempConfigFile(t, `
private_key: "test-key"
oauth_token_url: "https://example.com/token"
oauth_response_field: "access_token"
`)
			clearConfigEnvVars(t)
			t.Setenv(envConfigFilePath, configPath)
			t.Setenv(envSoftTokenLifetime, tt.value)

			cfg := NewConfig()
			if cfg.SoftTokenLifetime != tt.expected {
				t.Errorf("expected %f, got: %f", tt.expected, cfg.SoftTokenLifetime)
			}
		})
	}
}
