//go:build !windows && !linux

package identity

func newPlatformKeyStore(_, _, fallbackPath string) KeyStore {
	return &FileKeyStore{Path: fallbackPath}
}
