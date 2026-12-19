package identity

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
)

var (
	ErrKeyNotFound      = errors.New("identity: encrypted key not found")
	ErrInsecureFileMode = errors.New("identity: key file permissions are too permissive (expected 0600)")
)

// KeyStore persists and loads the already Argon2id+ChaCha20-Poly1305 wrapped
// root key blob.
type KeyStore interface {
	Backend() string
	Save(wrappedBlob []byte) error
	Load() ([]byte, error)
	Delete() error
}

// FileKeyStore stores the wrapped key blob in a local 0600 file using atomic
// write-temp + sync + rename.
type FileKeyStore struct {
	Path string
}

// Backend returns the backend identifier.
func (s *FileKeyStore) Backend() string {
	return "file-0600"
}

// Save writes wrappedBlob atomically with 0600 permissions.
func (s *FileKeyStore) Save(wrappedBlob []byte) error {
	return WriteAtomic0600(s.Path, wrappedBlob)
}

// Load reads wrappedBlob and verifies 0600 permissions on non-Windows OSes.
func (s *FileKeyStore) Load() ([]byte, error) {
	info, err := os.Stat(s.Path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrKeyNotFound
		}
		return nil, fmt.Errorf("stat key file: %w", err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%w: got %o", ErrInsecureFileMode, info.Mode().Perm())
	}
	data, err := os.ReadFile(s.Path)
	if err != nil {
		return nil, fmt.Errorf("read key file: %w", err)
	}
	return data, nil
}

// Delete removes the stored key file if present.
func (s *FileKeyStore) Delete() error {
	err := os.Remove(s.Path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// AutoKeyStore selects the platform OS keystore (DPAPI on Windows, Secret
// Service on Linux) with clean fallback to FileKeyStore(fallbackPath).
func AutoKeyStore(service, account, fallbackPath string) KeyStore {
	return newPlatformKeyStore(service, account, fallbackPath)
}

// WriteAtomic0600 writes data to path atomically with 0600 file permissions and
// 0700 parent directory permissions.
func WriteAtomic0600(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("mkdir %s: %w", dir, err)
	}

	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("rename temp file: %w", err)
	}
	cleanup = false
	return nil
}
