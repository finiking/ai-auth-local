package app

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/ZSeven-W/ai-auth-local/internal/vault"
)

type App struct {
	vaultPath string
}

func New(vaultPath string) *App {
	return &App{vaultPath: vaultPath}
}

func DefaultVaultPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory: %w", err)
	}
	return filepath.Join(home, ".ai-auth-local", "vault.json"), nil
}

func (a *App) VaultExists() bool {
	_, err := os.Stat(a.vaultPath)
	return err == nil
}

func (a *App) Add(name, key, password string) error {
	if err := validateName(name); err != nil {
		return err
	}
	if key == "" {
		return errors.New("key value cannot be empty")
	}

	v, err := a.loadOrCreate(password)
	if err != nil {
		return err
	}

	v.Set(name, key)
	return vault.Save(a.vaultPath, password, v)
}

func (a *App) List(password string) ([]string, error) {
	v, err := a.load(password)
	if err != nil {
		return nil, err
	}

	names := v.Names()
	sort.Strings(names)
	return names, nil
}

func (a *App) Get(name, password string) (string, error) {
	if err := validateName(name); err != nil {
		return "", err
	}

	v, err := a.load(password)
	if err != nil {
		return "", err
	}

	value, err := v.Get(name)
	if err != nil {
		return "", err
	}
	return value, nil
}

func (a *App) Remove(name, password string) error {
	if err := validateName(name); err != nil {
		return err
	}

	v, err := a.load(password)
	if err != nil {
		return err
	}

	if err := v.Delete(name); err != nil {
		return err
	}

	return vault.Save(a.vaultPath, password, v)
}

func (a *App) Env(name, password string) (string, error) {
	value, err := a.Get(name, password)
	if err != nil {
		return "", err
	}

	return fmt.Sprintf("export %s=%s", name, shellQuote(value)), nil
}

func (a *App) load(password string) (*vault.Vault, error) {
	if strings.TrimSpace(password) == "" {
		return nil, errors.New("vault password cannot be empty")
	}
	return vault.Load(a.vaultPath, password)
}

func (a *App) loadOrCreate(password string) (*vault.Vault, error) {
	if strings.TrimSpace(password) == "" {
		return nil, errors.New("vault password cannot be empty")
	}

	if !a.VaultExists() {
		return vault.New(), nil
	}

	return vault.Load(a.vaultPath, password)
}

func validateName(name string) error {
	if strings.TrimSpace(name) == "" {
		return errors.New("name cannot be empty")
	}
	if strings.ContainsAny(name, " \t\r\n") {
		return errors.New("name cannot contain whitespace")
	}
	return nil
}

func shellQuote(value string) string {
	if value == "" {
		return "''"
	}
	return "'" + strings.ReplaceAll(value, "'", "'\"'\"'") + "'"
}
