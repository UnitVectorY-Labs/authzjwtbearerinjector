package logger

import (
	"bytes"
	"log"
	"os"
	"testing"
)

func TestIsDebugLogEnabled_DefaultFalse(t *testing.T) {
	original := debugLogEnabled
	t.Cleanup(func() { debugLogEnabled = original })

	debugLogEnabled = false
	if IsDebugLogEnabled() {
		t.Error("expected IsDebugLogEnabled() to return false when debug is disabled")
	}
}

func TestIsDebugLogEnabled_True(t *testing.T) {
	original := debugLogEnabled
	t.Cleanup(func() { debugLogEnabled = original })

	debugLogEnabled = true
	if !IsDebugLogEnabled() {
		t.Error("expected IsDebugLogEnabled() to return true when debug is enabled")
	}
}

func TestDebugLog_DisabledNoOutput(t *testing.T) {
	original := debugLogEnabled
	t.Cleanup(func() { debugLogEnabled = original })

	debugLogEnabled = false

	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	DebugLog("should not appear %s", "test")

	if buf.Len() != 0 {
		t.Errorf("expected no output when debug is disabled, got: %s", buf.String())
	}
}

func TestDebugLog_EnabledOutputs(t *testing.T) {
	original := debugLogEnabled
	t.Cleanup(func() { debugLogEnabled = original })

	debugLogEnabled = true

	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	DebugLog("hello %s", "world")

	output := buf.String()
	if output == "" {
		t.Error("expected output when debug is enabled, got nothing")
	}
	if !bytes.Contains(buf.Bytes(), []byte("hello world")) {
		t.Errorf("expected output to contain 'hello world', got: %s", output)
	}
}

// TestInit_SetsDebugLogFromEnv verifies the logic used by init() to read DEBUG env var.
func TestInit_SetsDebugLogFromEnv(t *testing.T) {
	original := debugLogEnabled
	originalEnv, envWasSet := os.LookupEnv(envDebug)
	t.Cleanup(func() {
		debugLogEnabled = original
		if envWasSet {
			_ = os.Setenv(envDebug, originalEnv)
		} else {
			_ = os.Unsetenv(envDebug)
		}
	})

	t.Setenv(envDebug, "true")
	debugLogEnabled = os.Getenv(envDebug) == "true"
	if !IsDebugLogEnabled() {
		t.Error("expected debug to be enabled when DEBUG=true")
	}

	t.Setenv(envDebug, "false")
	debugLogEnabled = os.Getenv(envDebug) == "true"
	if IsDebugLogEnabled() {
		t.Error("expected debug to be disabled when DEBUG=false")
	}

	if err := os.Unsetenv(envDebug); err != nil {
		t.Fatalf("failed to unset DEBUG: %v", err)
	}
	debugLogEnabled = os.Getenv(envDebug) == "true"
	if IsDebugLogEnabled() {
		t.Error("expected debug to be disabled when DEBUG is unset")
	}
}
