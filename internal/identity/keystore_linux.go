//go:build linux

package identity

import (
	"encoding/base64"
	"errors"
	"fmt"

	"github.com/godbus/dbus/v5"
)

const (
	secretServiceDest      = "org.freedesktop.secrets"
	secretServicePath      = dbus.ObjectPath("/org/freedesktop/secrets")
	secretDefaultAliasPath = dbus.ObjectPath("/org/freedesktop/secrets/aliases/default")
)

type secretItem struct {
	Session     dbus.ObjectPath
	Parameters  []byte
	Value       []byte
	ContentType string
}

// SecretServiceKeyStore stores the Argon2id+AEAD wrapped key blob in Linux
// org.freedesktop.secrets over pure-Go D-Bus, falling back to FileKeyStore(0600)
// when no D-Bus Secret Service session is available.
type SecretServiceKeyStore struct {
	service  string
	account  string
	fallback *FileKeyStore
}

func newPlatformKeyStore(service, account, fallbackPath string) KeyStore {
	if service == "" {
		service = "keyline6"
	}
	if account == "" {
		account = "root-identity"
	}
	return &SecretServiceKeyStore{
		service:  service,
		account:  account,
		fallback: &FileKeyStore{Path: fallbackPath},
	}
}

func (s *SecretServiceKeyStore) Backend() string {
	conn, session, err := openSecretSession()
	if err != nil {
		return s.fallback.Backend()
	}
	closeSecretSession(conn, session)
	return "linux-secret-service"
}

func (s *SecretServiceKeyStore) Save(wrappedBlob []byte) error {
	if err := s.saveDBus(wrappedBlob); err == nil {
		return nil
	}
	return s.fallback.Save(wrappedBlob)
}

func (s *SecretServiceKeyStore) Load() ([]byte, error) {
	if blob, err := s.loadDBus(); err == nil {
		return blob, nil
	}
	return s.fallback.Load()
}

func (s *SecretServiceKeyStore) Delete() error {
	errDBus := s.deleteDBus()
	errFile := s.fallback.Delete()
	if errFile != nil {
		return errFile
	}
	if errDBus != nil && !errors.Is(errDBus, ErrKeyNotFound) {
		return nil
	}
	return nil
}

func (s *SecretServiceKeyStore) attrs() map[string]string {
	return map[string]string{
		"service": s.service,
		"account": s.account,
	}
}

func openSecretSession() (*dbus.Conn, dbus.ObjectPath, error) {
	conn, err := dbus.SessionBus()
	if err != nil {
		return nil, "", err
	}
	svc := conn.Object(secretServiceDest, secretServicePath)
	var out dbus.Variant
	var sessionPath dbus.ObjectPath
	err = svc.Call("org.freedesktop.Secret.Service.OpenSession", 0, "plain", dbus.MakeVariant("")).Store(&out, &sessionPath)
	if err != nil {
		_ = conn.Close()
		return nil, "", err
	}
	return conn, sessionPath, nil
}

func closeSecretSession(conn *dbus.Conn, sessionPath dbus.ObjectPath) {
	if conn == nil {
		return
	}
	if sessionPath != "" {
		_ = conn.Object(secretServiceDest, sessionPath).Call("org.freedesktop.Secret.Session.Close", 0).Err
	}
	_ = conn.Close()
}

func unlockObject(conn *dbus.Conn, obj dbus.ObjectPath) error {
	svc := conn.Object(secretServiceDest, secretServicePath)
	var unlocked []dbus.ObjectPath
	var prompt dbus.ObjectPath
	err := svc.Call("org.freedesktop.Secret.Service.Unlock", 0, []dbus.ObjectPath{obj}).Store(&unlocked, &prompt)
	if err != nil {
		return err
	}
	if prompt != "" && prompt != "/" {
		return errors.New("secret service unlock requires interactive prompt")
	}
	return nil
}

func (s *SecretServiceKeyStore) saveDBus(wrappedBlob []byte) error {
	conn, session, err := openSecretSession()
	if err != nil {
		return err
	}
	defer closeSecretSession(conn, session)

	if err := unlockObject(conn, secretDefaultAliasPath); err != nil {
		return err
	}

	encoded := base64.StdEncoding.EncodeToString(wrappedBlob)
	props := map[string]dbus.Variant{
		"org.freedesktop.Secret.Item.Label":      dbus.MakeVariant(fmt.Sprintf("%s (%s)", s.service, s.account)),
		"org.freedesktop.Secret.Item.Attributes": dbus.MakeVariant(s.attrs()),
	}
	sec := secretItem{
		Session:     session,
		Parameters:  nil,
		Value:       []byte(encoded),
		ContentType: "text/plain",
	}

	col := conn.Object(secretServiceDest, secretDefaultAliasPath)
	var item dbus.ObjectPath
	var prompt dbus.ObjectPath
	err = col.Call("org.freedesktop.Secret.Collection.CreateItem", 0, props, sec, true).Store(&item, &prompt)
	if err != nil {
		return err
	}
	if prompt != "" && prompt != "/" {
		return errors.New("secret service create item requires interactive prompt")
	}
	return nil
}

func (s *SecretServiceKeyStore) loadDBus() ([]byte, error) {
	conn, session, err := openSecretSession()
	if err != nil {
		return nil, err
	}
	defer closeSecretSession(conn, session)

	svc := conn.Object(secretServiceDest, secretServicePath)
	var unlocked, locked []dbus.ObjectPath
	if err := svc.Call("org.freedesktop.Secret.Service.SearchItems", 0, s.attrs()).Store(&unlocked, &locked); err != nil {
		return nil, err
	}
	var itemPath dbus.ObjectPath
	if len(unlocked) > 0 {
		itemPath = unlocked[0]
	} else if len(locked) > 0 {
		if err := unlockObject(conn, locked[0]); err != nil {
			return nil, err
		}
		itemPath = locked[0]
	} else {
		return nil, ErrKeyNotFound
	}

	var secrets map[dbus.ObjectPath]secretItem
	if err := svc.Call("org.freedesktop.Secret.Service.GetSecrets", 0, []dbus.ObjectPath{itemPath}, session).Store(&secrets); err != nil {
		return nil, err
	}
	sec, ok := secrets[itemPath]
	if !ok {
		return nil, ErrKeyNotFound
	}
	defer ZeroBytes(sec.Value)
	return base64.StdEncoding.DecodeString(string(sec.Value))
}

func (s *SecretServiceKeyStore) deleteDBus() error {
	conn, session, err := openSecretSession()
	if err != nil {
		return err
	}
	defer closeSecretSession(conn, session)

	svc := conn.Object(secretServiceDest, secretServicePath)
	var unlocked, locked []dbus.ObjectPath
	if err := svc.Call("org.freedesktop.Secret.Service.SearchItems", 0, s.attrs()).Store(&unlocked, &locked); err != nil {
		return err
	}
	all := append(unlocked, locked...)
	if len(all) == 0 {
		return ErrKeyNotFound
	}
	for _, item := range all {
		var prompt dbus.ObjectPath
		_ = conn.Object(secretServiceDest, item).Call("org.freedesktop.Secret.Item.Delete", 0).Store(&prompt)
	}
	return nil
}
