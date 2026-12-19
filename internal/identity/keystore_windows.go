//go:build windows

package identity

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

const dpapiEntropyLabel = "keyline6-dpapi-v1"

// DPAPIKeyStore wraps the Argon2id+AEAD encrypted key envelope with Windows
// DPAPI (CryptProtectData) tied to the current Windows user before persisting
// via FileKeyStore.
type DPAPIKeyStore struct {
	file *FileKeyStore
}

func newPlatformKeyStore(_, _, fallbackPath string) KeyStore {
	return &DPAPIKeyStore{
		file: &FileKeyStore{Path: fallbackPath},
	}
}

func (s *DPAPIKeyStore) Backend() string {
	return "windows-dpapi"
}

func (s *DPAPIKeyStore) Save(wrappedBlob []byte) error {
	protected, err := dpapiProtect(wrappedBlob)
	if err != nil {
		return fmt.Errorf("dpapi protect: %w", err)
	}
	defer ZeroBytes(protected)
	return s.file.Save(protected)
}

func (s *DPAPIKeyStore) Load() ([]byte, error) {
	protected, err := s.file.Load()
	if err != nil {
		return nil, err
	}
	defer ZeroBytes(protected)
	plain, err := dpapiUnprotect(protected)
	if err != nil {
		return nil, fmt.Errorf("dpapi unprotect: %w", err)
	}
	return plain, nil
}

func (s *DPAPIKeyStore) Delete() error {
	return s.file.Delete()
}

func dpapiProtect(data []byte) ([]byte, error) {
	if len(data) == 0 {
		return nil, ErrInvalidEnvelope
	}
	entropy := []byte(dpapiEntropyLabel)
	inBlob := windows.DataBlob{
		Size: uint32(len(data)),
		Data: &data[0],
	}
	entropyBlob := windows.DataBlob{
		Size: uint32(len(entropy)),
		Data: &entropy[0],
	}
	var outBlob windows.DataBlob
	err := windows.CryptProtectData(
		&inBlob,
		nil,
		&entropyBlob,
		0,
		nil,
		windows.CRYPTPROTECT_UI_FORBIDDEN,
		&outBlob,
	)
	if err != nil {
		return nil, err
	}
	defer func() {
		_, _ = windows.LocalFree(windows.Handle(unsafe.Pointer(outBlob.Data)))
	}()

	out := make([]byte, outBlob.Size)
	copy(out, unsafe.Slice(outBlob.Data, outBlob.Size))
	return out, nil
}

func dpapiUnprotect(data []byte) ([]byte, error) {
	if len(data) == 0 {
		return nil, ErrInvalidEnvelope
	}
	entropy := []byte(dpapiEntropyLabel)
	inBlob := windows.DataBlob{
		Size: uint32(len(data)),
		Data: &data[0],
	}
	entropyBlob := windows.DataBlob{
		Size: uint32(len(entropy)),
		Data: &entropy[0],
	}
	var outBlob windows.DataBlob
	err := windows.CryptUnprotectData(
		&inBlob,
		nil,
		&entropyBlob,
		0,
		nil,
		windows.CRYPTPROTECT_UI_FORBIDDEN,
		&outBlob,
	)
	if err != nil {
		return nil, err
	}
	defer func() {
		raw := unsafe.Slice(outBlob.Data, outBlob.Size)
		ZeroBytes(raw)
		_, _ = windows.LocalFree(windows.Handle(unsafe.Pointer(outBlob.Data)))
	}()

	out := make([]byte, outBlob.Size)
	copy(out, unsafe.Slice(outBlob.Data, outBlob.Size))
	return out, nil
}
