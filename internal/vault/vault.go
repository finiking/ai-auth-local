package vault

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
	"path/filepath"
	"sort"
)

const (
	fileVersion = 1
	saltSize    = 16
	keySize     = 32
	iterations  = 600_000
)

var (
	ErrInvalidPassword = errors.New("invalid vault password")
	ErrNotFound        = errors.New("key not found")
)

type Vault struct {
	entries map[string]string
}

type fileEnvelope struct {
	Version    int    `json:"version"`
	Salt       string `json:"salt"`
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`
}

type payload struct {
	Entries map[string]string `json:"entries"`
}

func New() *Vault {
	return &Vault{entries: make(map[string]string)}
}

func Load(path, password string) (*Vault, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	var envelope fileEnvelope
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return nil, fmt.Errorf("decode vault envelope: %w", err)
	}
	if envelope.Version != fileVersion {
		return nil, fmt.Errorf("unsupported vault version %d", envelope.Version)
	}

	salt, err := base64.StdEncoding.DecodeString(envelope.Salt)
	if err != nil {
		return nil, fmt.Errorf("decode salt: %w", err)
	}
	nonce, err := base64.StdEncoding.DecodeString(envelope.Nonce)
	if err != nil {
		return nil, fmt.Errorf("decode nonce: %w", err)
	}
	ciphertext, err := base64.StdEncoding.DecodeString(envelope.Ciphertext)
	if err != nil {
		return nil, fmt.Errorf("decode ciphertext: %w", err)
	}

	plaintext, err := decrypt(password, salt, nonce, ciphertext)
	if err != nil {
		if errors.Is(err, ErrInvalidPassword) {
			return nil, err
		}
		return nil, fmt.Errorf("decrypt vault: %w", err)
	}

	var data payload
	if err := json.Unmarshal(plaintext, &data); err != nil {
		return nil, fmt.Errorf("decode vault payload: %w", err)
	}
	if data.Entries == nil {
		data.Entries = make(map[string]string)
	}

	return &Vault{entries: data.Entries}, nil
}

func Save(path, password string, v *Vault) error {
	if v == nil {
		return errors.New("vault is nil")
	}

	encoded, err := json.Marshal(payload{Entries: v.entries})
	if err != nil {
		return fmt.Errorf("encode vault payload: %w", err)
	}

	salt := make([]byte, saltSize)
	if _, err := rand.Read(salt); err != nil {
		return fmt.Errorf("generate salt: %w", err)
	}

	nonce, ciphertext, err := encrypt(password, salt, encoded)
	if err != nil {
		return fmt.Errorf("encrypt vault: %w", err)
	}

	envelope, err := json.MarshalIndent(fileEnvelope{
		Version:    fileVersion,
		Salt:       base64.StdEncoding.EncodeToString(salt),
		Nonce:      base64.StdEncoding.EncodeToString(nonce),
		Ciphertext: base64.StdEncoding.EncodeToString(ciphertext),
	}, "", "  ")
	if err != nil {
		return fmt.Errorf("encode vault envelope: %w", err)
	}
	envelope = append(envelope, '\n')

	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("create vault directory: %w", err)
	}

	tempPath := path + ".tmp"
	if err := os.WriteFile(tempPath, envelope, 0o600); err != nil {
		return fmt.Errorf("write temp vault file: %w", err)
	}
	if err := os.Rename(tempPath, path); err != nil {
		_ = os.Remove(tempPath)
		return fmt.Errorf("replace vault file: %w", err)
	}

	return nil
}

func (v *Vault) Set(name, value string) {
	v.entries[name] = value
}

func (v *Vault) Get(name string) (string, error) {
	value, ok := v.entries[name]
	if !ok {
		return "", ErrNotFound
	}
	return value, nil
}

func (v *Vault) Delete(name string) error {
	if _, ok := v.entries[name]; !ok {
		return ErrNotFound
	}
	delete(v.entries, name)
	return nil
}

func (v *Vault) Names() []string {
	names := make([]string, 0, len(v.entries))
	for name := range v.entries {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func encrypt(password string, salt, plaintext []byte) ([]byte, []byte, error) {
	key, err := pbkdf2.Key(sha256.New, password, salt, iterations, keySize)
	if err != nil {
		return nil, nil, fmt.Errorf("derive key: %w", err)
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, fmt.Errorf("create cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, fmt.Errorf("create gcm: %w", err)
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, fmt.Errorf("generate nonce: %w", err)
	}

	return nonce, gcm.Seal(nil, nonce, plaintext, nil), nil
}

func decrypt(password string, salt, nonce, ciphertext []byte) ([]byte, error) {
	key, err := pbkdf2.Key(sha256.New, password, salt, iterations, keySize)
	if err != nil {
		return nil, fmt.Errorf("derive key: %w", err)
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("create cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create gcm: %w", err)
	}

	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, ErrInvalidPassword
	}

	return plaintext, nil
}
