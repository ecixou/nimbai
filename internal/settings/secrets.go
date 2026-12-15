package settings

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
)

// Secrets are kept encrypted (AES-256-GCM) in secrets.enc. The key comes
// from one of two places:
//
//   - keyfile: a random key in secret.key next to it. This keeps the secrets
//     out of anything that copies or shows the one file (a backup, a sync
//     tool, a support ticket, grep), not from someone who has the whole
//     directory.
//   - passphrase: derived from NIMBAI_PASSPHRASE (PBKDF2-SHA256), and then
//     no key is stored on disk at all. Meant for servers: without the
//     variable the secrets cannot be read.
//
// A plaintext secrets.json from an older version is encrypted on first use
// and removed.

// PassphraseEnv names the variable that switches to passphrase mode.
const PassphraseEnv = "NIMBAI_PASSPHRASE"

const (
	secretsFile = "secrets.enc"
	keyFile     = "secret.key"
	legacyFile  = "secrets.json"
	kdfKeyfile  = "keyfile"
	kdfPass     = "pbkdf2-sha256"
	kdfIter     = 600_000
	aad         = "nimbai-secrets-v1"
)

type sealed struct {
	V     int    `json:"v"`
	KDF   string `json:"kdf"`
	Iter  int    `json:"iter,omitempty"`
	Salt  string `json:"salt,omitempty"`
	Nonce string `json:"nonce"`
	Data  string `json:"data"`
}

// SecretsMode says how the secrets are protected: "keyfile", "passphrase",
// or "" when there are none yet.
func (s *Store) SecretsMode() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, err := os.ReadFile(s.path(secretsFile))
	if err != nil {
		return ""
	}
	var f sealed
	if json.Unmarshal(b, &f) != nil {
		return ""
	}
	if f.KDF == kdfPass {
		return "passphrase"
	}
	return "keyfile"
}

func (s *Store) passKey(salt []byte, iter int) ([]byte, error) {
	pass := os.Getenv(PassphraseEnv)
	if pass == "" {
		return nil, fmt.Errorf("the secrets are protected by a passphrase: set %s", PassphraseEnv)
	}
	ck := pass + "\x00" + string(salt)
	if s.derived != nil && s.derivedFor == ck {
		return s.derived, nil
	}
	k, err := pbkdf2.Key(sha256.New, pass, salt, iter, 32)
	if err != nil {
		return nil, err
	}
	s.derived, s.derivedFor = k, ck
	return k, nil
}

func (s *Store) fileKey(create bool) ([]byte, error) {
	b, err := os.ReadFile(s.path(keyFile))
	if err == nil {
		k, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
		if err != nil || len(k) != 32 {
			return nil, fmt.Errorf("%s is damaged", keyFile)
		}
		return k, nil
	}
	if !errors.Is(err, os.ErrNotExist) || !create {
		return nil, fmt.Errorf("cannot read %s: %w", keyFile, err)
	}
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		return nil, err
	}
	if err := writePrivate(s.path(keyFile), []byte(base64.StdEncoding.EncodeToString(k)+"\n")); err != nil {
		return nil, err
	}
	return k, nil
}

func open(key []byte, f sealed) (map[string]string, error) {
	nonce, err1 := base64.StdEncoding.DecodeString(f.Nonce)
	data, err2 := base64.StdEncoding.DecodeString(f.Data)
	if err1 != nil || err2 != nil {
		return nil, fmt.Errorf("%s is damaged", secretsFile)
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	g, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	plain, err := g.Open(nil, nonce, data, []byte(aad))
	if err != nil {
		return nil, fmt.Errorf("cannot decrypt %s (wrong %s, or a different %s?)", secretsFile, PassphraseEnv, keyFile)
	}
	m := map[string]string{}
	return m, json.Unmarshal(plain, &m)
}

// readSecrets returns the decrypted secrets. Callers hold s.mu.
func (s *Store) readSecrets() (map[string]string, error) {
	b, err := os.ReadFile(s.path(secretsFile))
	if errors.Is(err, os.ErrNotExist) {
		return s.migrateLegacy()
	}
	if err != nil {
		return nil, err
	}
	var f sealed
	if err := json.Unmarshal(b, &f); err != nil || f.V != 1 {
		return nil, fmt.Errorf("%s is damaged or from a newer version", secretsFile)
	}
	var key []byte
	switch f.KDF {
	case kdfKeyfile:
		key, err = s.fileKey(false)
	case kdfPass:
		salt, derr := base64.StdEncoding.DecodeString(f.Salt)
		if derr != nil || f.Iter < 100_000 {
			return nil, fmt.Errorf("%s is damaged", secretsFile)
		}
		key, err = s.passKey(salt, f.Iter)
	default:
		return nil, fmt.Errorf("%s uses an unknown key method %q", secretsFile, f.KDF)
	}
	if err != nil {
		return nil, err
	}
	return open(key, f)
}

// migrateLegacy encrypts a plaintext secrets.json and removes it.
func (s *Store) migrateLegacy() (map[string]string, error) {
	m := map[string]string{}
	b, err := os.ReadFile(s.path(legacyFile))
	if errors.Is(err, os.ErrNotExist) {
		return m, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("%s: %w", legacyFile, err)
	}
	if err := s.writeSecrets(m); err != nil {
		return nil, err
	}
	return m, nil
}

// writeSecrets encrypts and stores the secrets. With the passphrase set the
// key is derived from it and a key file is removed; otherwise the key file
// is used (and created). Callers hold s.mu.
func (s *Store) writeSecrets(m map[string]string) error {
	if err := s.ensure(); err != nil {
		return err
	}
	plain, _ := json.Marshal(m)
	f := sealed{V: 1}
	var key []byte
	var err error
	if os.Getenv(PassphraseEnv) != "" {
		salt := make([]byte, 16)
		if _, err := rand.Read(salt); err != nil {
			return err
		}
		f.KDF, f.Iter, f.Salt = kdfPass, kdfIter, base64.StdEncoding.EncodeToString(salt)
		key, err = s.passKey(salt, kdfIter)
	} else {
		f.KDF = kdfKeyfile
		key, err = s.fileKey(true)
	}
	if err != nil {
		return err
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		return err
	}
	g, err := cipher.NewGCM(blk)
	if err != nil {
		return err
	}
	nonce := make([]byte, g.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	f.Nonce = base64.StdEncoding.EncodeToString(nonce)
	f.Data = base64.StdEncoding.EncodeToString(g.Seal(nil, nonce, plain, []byte(aad)))
	b, _ := json.Marshal(f)
	if err := writePrivate(s.path(secretsFile), b); err != nil {
		return err
	}
	_ = os.Remove(s.path(legacyFile))
	if f.KDF == kdfPass {
		_ = os.Remove(s.path(keyFile))
	}
	return nil
}
