package settings

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSecretsAreEncryptedOnDisk(t *testing.T) {
	t.Setenv(PassphraseEnv, "")
	dir := t.TempDir()
	s := NewStore(dir)
	if err := s.SetSecret("llm", "sk-PLAINTEXT-MARKER"); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "secrets.enc"))
	if len(b) == 0 || strings.Contains(string(b), "PLAINTEXT-MARKER") || strings.Contains(string(b), "llm") {
		t.Fatalf("secrets.enc shows its content: %s", b)
	}
	if s.SecretsMode() != "keyfile" {
		t.Errorf("mode %q", s.SecretsMode())
	}
	// a fresh store (another process) reads it with the key file
	if v, err := NewStore(dir).Resolve("secret:llm"); err != nil || v != "sk-PLAINTEXT-MARKER" {
		t.Fatalf("%q %v", v, err)
	}
	// without the key file the secrets are unreadable, and say why
	_ = os.Rename(filepath.Join(dir, "secret.key"), filepath.Join(dir, "elsewhere"))
	if _, err := NewStore(dir).Resolve("secret:llm"); err == nil || !strings.Contains(err.Error(), "secret.key") {
		t.Errorf("err = %v", err)
	}
	// and a different key does not open them
	_ = os.WriteFile(filepath.Join(dir, "secret.key"), []byte("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"), 0o600)
	if _, err := NewStore(dir).Resolve("secret:llm"); err == nil || !strings.Contains(err.Error(), "cannot decrypt") {
		t.Errorf("err = %v", err)
	}
}

func TestPlaintextSecretsFromOlderVersionsAreEncryptedAndRemoved(t *testing.T) {
	t.Setenv(PassphraseEnv, "")
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "secrets.json"), []byte(`{"llm":"old-key"}`), 0o600)
	s := NewStore(dir)
	if v, err := s.Resolve("secret:llm"); err != nil || v != "old-key" {
		t.Fatalf("%q %v", v, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "secrets.json")); !os.IsNotExist(err) {
		t.Error("the plaintext file is still there")
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "secrets.enc")); strings.Contains(string(b), "old-key") {
		t.Error("not encrypted")
	}
}

func TestPassphraseModeKeepsNoKeyOnDisk(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(PassphraseEnv, "")
	_ = NewStore(dir).SetSecret("a", "1") // starts in keyfile mode
	t.Setenv(PassphraseEnv, "correct horse battery staple")
	s := NewStore(dir)
	if err := s.SetSecret("b", "2"); err != nil { // re-encrypts with the passphrase
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "secret.key")); !os.IsNotExist(err) {
		t.Error("the key file stayed after switching to a passphrase")
	}
	if s.SecretsMode() != "passphrase" {
		t.Errorf("mode %q", s.SecretsMode())
	}
	if v, err := NewStore(dir).Resolve("secret:a"); err != nil || v != "1" {
		t.Fatalf("%q %v", v, err)
	}
	t.Setenv(PassphraseEnv, "wrong")
	if _, err := NewStore(dir).Resolve("secret:b"); err == nil {
		t.Error("opened with the wrong passphrase")
	}
	t.Setenv(PassphraseEnv, "")
	s2 := NewStore(dir)
	if _, err := s2.Resolve("secret:b"); err == nil || !strings.Contains(err.Error(), PassphraseEnv) {
		t.Errorf("err = %v", err)
	}
	// and nothing silently falls back to an unprotected key file
	if err := s2.SetSecret("c", "3"); err == nil {
		t.Error("wrote secrets without the passphrase")
	}
}
