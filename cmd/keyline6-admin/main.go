package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/term"

	"keyline6/internal/identity"
	"keyline6/internal/org"
	"keyline6/internal/sanitize"
	"keyline6/internal/transport"
)

const adminKeyAAD = "keyline6-org-admin-key-v1"

type adminKeyEnvelope struct {
	Version    uint8  `json:"version"`
	Salt       []byte `json:"salt"`
	Nonce      []byte `json:"nonce"`
	Ciphertext []byte `json:"ciphertext"`
}

type strList []string

func (s *strList) String() string { return strings.Join(*s, ",") }
func (s *strList) Set(v string) error {
	*s = append(*s, v)
	return nil
}

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(2)
	}
	sub := os.Args[1]
	var err error
	switch sub {
	case "init-org":
		err = cmdInitOrg(os.Args[2:])
	case "enroll":
		err = cmdEnroll(os.Args[2:])
	case "add-channel":
		err = cmdAddChannel(os.Args[2:])
	case "revoke":
		err = cmdRevoke(os.Args[2:])
	case "export-relay-conf":
		err = cmdExportRelayConf(os.Args[2:])
	case "verify":
		err = cmdVerify(os.Args[2:])
	default:
		printUsage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "keyline6-admin %s: %v\n", sub, err)
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Fprintln(os.Stderr, "Usage: keyline6-admin <init-org|enroll|add-channel|revoke|export-relay-conf|verify> [flags]")
}

func cmdInitOrg(args []string) error {
	fs := flag.NewFlagSet("init-org", flag.ExitOnError)
	var outKey, outPolicy, orgID, orgName, groupPass, passEnv string
	var relays strList
	fs.StringVar(&outKey, "out-key", "org-admin.key.enc", "Output path for encrypted Org Admin Ed25519 root key")
	fs.StringVar(&outPolicy, "out-policy", "org-lock.policy", "Output path for signed org-lock.policy")
	fs.StringVar(&orgID, "org-id", "org-1", "Organization identifier")
	fs.StringVar(&orgName, "org-name", "KeyLine6 Org", "Organization display name")
	fs.Var(&relays, "relay", "Pinned org QUIC relay URI (quic://host:port?key=<64-hex>); repeatable")
	fs.StringVar(&groupPass, "group-password", "", "Organization Yggdrasil GroupPassword")
	fs.StringVar(&passEnv, "passphrase-env", "", "Optional env var for admin key passphrase")
	_ = fs.Parse(args)

	if len(relays) == 0 || groupPass == "" {
		return errors.New("--relay and --group-password are required")
	}
	for _, r := range relays {
		if _, _, err := transport.ValidateRelayURI(r); err != nil {
			return err
		}
	}

	pass, err := readAdminPassphrase(passEnv)
	if err != nil {
		return err
	}
	defer identity.ZeroBytes(pass)

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	defer identity.ZeroBytes(priv)

	if err := saveEncryptedAdminKey(outKey, priv, pass); err != nil {
		return err
	}

	policy, err := org.SignPolicy(priv, org.OrgPolicy{
		Version:       1,
		OrgID:         orgID,
		OrgName:       orgName,
		IssuedAtUnix:  time.Now().UTC().Unix(),
		Relays:        relays,
		GroupPassword: groupPass,
	})
	if err != nil {
		return err
	}
	if err := org.SavePolicy(outPolicy, policy); err != nil {
		return err
	}

	pubHex := hex.EncodeToString(pub)
	fmt.Printf("Organization initialized.\nAdminPub (pin via -ldflags \"-X keyline6/internal/org.PinnedAdminPubHex=%s\"):\n  %s\nSaved admin key: %s\nSaved signed policy (v1): %s\n",
		pubHex, pubHex, outKey, outPolicy)
	return nil
}

func cmdEnroll(args []string) error {
	fs := flag.NewFlagSet("enroll", flag.ExitOnError)
	var keyPath, policyPath, memberInput, alias, roleStr, passEnv string
	fs.StringVar(&keyPath, "admin-key", "org-admin.key.enc", "Encrypted Org Admin key")
	fs.StringVar(&policyPath, "policy", "org-lock.policy", "Signed org-lock.policy path")
	fs.StringVar(&memberInput, "member", "", "Member kl6: code, keyline6://pair URI, or @my-pair.txt")
	fs.StringVar(&alias, "alias", "", "Member display alias")
	fs.StringVar(&roleStr, "role", "employee", "Member role: admin | manager | employee")
	fs.StringVar(&passEnv, "passphrase-env", "", "Optional env var for admin key passphrase")
	_ = fs.Parse(args)

	role := org.Role(strings.ToLower(roleStr))
	if !role.Valid() || memberInput == "" || alias == "" {
		return errors.New("--member, --alias, and valid --role (admin|manager|employee) required")
	}

	bundle, err := parseMemberToken(memberInput)
	if err != nil {
		return err
	}
	priv, p, err := loadAdminAndPolicy(keyPath, policyPath, passEnv)
	if err != nil {
		return err
	}
	defer identity.ZeroBytes(priv)

	cleanAlias := sanitize.SanitizeSingleLine(alias)
	replaced := false
	for i := range p.Members {
		if string(p.Members[i].Ed25519Pub) == string(bundle.Ed25519Pub) {
			p.Members[i] = org.OrgMember{
				Ed25519Pub:    bundle.Ed25519Pub,
				X25519Pub:     bundle.X25519Pub,
				CreatedAtUnix: bundle.CreatedAtUnix,
				BindingSig:    bundle.BindingSig,
				Alias:         cleanAlias,
				Role:          role,
			}
			replaced = true
			break
		}
	}
	if !replaced {
		p.Members = append(p.Members, org.OrgMember{
			Ed25519Pub:    bundle.Ed25519Pub,
			X25519Pub:     bundle.X25519Pub,
			CreatedAtUnix: bundle.CreatedAtUnix,
			BindingSig:    bundle.BindingSig,
			Alias:         cleanAlias,
			Role:          role,
		})
	}
	p.Version++
	p.IssuedAtUnix = time.Now().UTC().Unix()
	signed, err := org.SignPolicy(priv, p)
	if err != nil {
		return err
	}
	if err := org.SavePolicy(policyPath, signed); err != nil {
		return err
	}
	fmt.Printf("Enrolled %s (%s) into policy v%d.\n", cleanAlias, role, signed.Version)
	return nil
}

func cmdAddChannel(args []string) error {
	fs := flag.NewFlagSet("add-channel", flag.ExitOnError)
	var keyPath, policyPath, name, topoStr, membersCSV, passEnv string
	fs.StringVar(&keyPath, "admin-key", "org-admin.key.enc", "Encrypted Org Admin key")
	fs.StringVar(&policyPath, "policy", "org-lock.policy", "Signed org-lock.policy path")
	fs.StringVar(&name, "name", "", "Channel name")
	fs.StringVar(&topoStr, "topology", "team", "Topology: direct | broadcast | report | team")
	fs.StringVar(&membersCSV, "members", "", "Comma-separated member aliases (required for team/direct; optional manager filter for report)")
	fs.StringVar(&passEnv, "passphrase-env", "", "Optional env var for admin key passphrase")
	_ = fs.Parse(args)

	topo := org.TopologyKind(strings.ToLower(topoStr))
	if !topo.Valid() || strings.TrimSpace(name) == "" {
		return errors.New("--name and valid --topology (direct|broadcast|report|team) required")
	}

	priv, p, err := loadAdminAndPolicy(keyPath, policyPath, passEnv)
	if err != nil {
		return err
	}
	defer identity.ZeroBytes(priv)

	var memberKeys []ed25519.PublicKey
	if strings.TrimSpace(membersCSV) != "" {
		for _, alias := range strings.Split(membersCSV, ",") {
			alias = strings.TrimSpace(alias)
			if alias == "" {
				continue
			}
			found := false
			for _, m := range p.Members {
				if strings.EqualFold(m.Alias, alias) || strings.EqualFold(hex.EncodeToString(m.Ed25519Pub), alias) {
					memberKeys = append(memberKeys, m.Ed25519Pub)
					found = true
					break
				}
			}
			if !found {
				return fmt.Errorf("member %q not found in policy", alias)
			}
		}
	}

	chID, err := org.NewChannelID()
	if err != nil {
		return err
	}
	p.Channels = append(p.Channels, org.OrgChannel{
		ID:       chID,
		Name:     sanitize.SanitizeSingleLine(name),
		Topology: topo,
		Members:  memberKeys,
	})
	p.Version++
	p.IssuedAtUnix = time.Now().UTC().Unix()
	signed, err := org.SignPolicy(priv, p)
	if err != nil {
		return err
	}
	if err := org.SavePolicy(policyPath, signed); err != nil {
		return err
	}
	fmt.Printf("Added %s channel #%s (policy v%d).\n", topo, name, signed.Version)
	return nil
}

func cmdRevoke(args []string) error {
	fs := flag.NewFlagSet("revoke", flag.ExitOnError)
	var keyPath, policyPath, target, passEnv string
	fs.StringVar(&keyPath, "admin-key", "org-admin.key.enc", "Encrypted Org Admin key")
	fs.StringVar(&policyPath, "policy", "org-lock.policy", "Signed org-lock.policy path")
	fs.StringVar(&target, "target", "", "Member alias or 64-hex Ed25519 key to revoke")
	fs.StringVar(&passEnv, "passphrase-env", "", "Optional env var for admin key passphrase")
	_ = fs.Parse(args)

	if strings.TrimSpace(target) == "" {
		return errors.New("--target required")
	}
	priv, p, err := loadAdminAndPolicy(keyPath, policyPath, passEnv)
	if err != nil {
		return err
	}
	defer identity.ZeroBytes(priv)

	var revPub ed25519.PublicKey
	var kept []org.OrgMember
	for _, m := range p.Members {
		if strings.EqualFold(m.Alias, target) || strings.EqualFold(hex.EncodeToString(m.Ed25519Pub), target) {
			revPub = m.Ed25519Pub
			continue
		}
		kept = append(kept, m)
	}
	if len(revPub) == 0 {
		return fmt.Errorf("target %q not found in active members", target)
	}
	p.Members = kept
	p.Revoked = append(p.Revoked, revPub)
	for i := range p.Channels {
		var chKept []ed25519.PublicKey
		for _, mk := range p.Channels[i].Members {
			if string(mk) != string(revPub) {
				chKept = append(chKept, mk)
			}
		}
		p.Channels[i].Members = chKept
	}
	p.Version++
	p.IssuedAtUnix = time.Now().UTC().Unix()
	signed, err := org.SignPolicy(priv, p)
	if err != nil {
		return err
	}
	if err := org.SavePolicy(policyPath, signed); err != nil {
		return err
	}
	fmt.Printf("Revoked %s in policy v%d.\n", target, signed.Version)
	return nil
}

func cmdExportRelayConf(args []string) error {
	fs := flag.NewFlagSet("export-relay-conf", flag.ExitOnError)
	var policyPath, outPath, listenAddr string
	fs.StringVar(&policyPath, "policy", "org-lock.policy", "Signed org-lock.policy path")
	fs.StringVar(&outPath, "out", "relay-yggdrasil.conf", "Output relay yggdrasil.conf snippet path")
	fs.StringVar(&listenAddr, "listen", "quic://0.0.0.0:9001", "Relay QUIC listen URI")
	_ = fs.Parse(args)

	p, err := org.LoadAndVerifyPolicy(policyPath, nil, nil)
	if err != nil {
		return err
	}
	keys := make([]string, 0, len(p.Members))
	for _, m := range p.Members {
		keys = append(keys, hex.EncodeToString(m.Ed25519Pub))
	}
	conf := map[string]any{
		"PrivateKey":          "REPLACE_WITH_RELAY_ED25519_PRIVATE_KEY_HEX",
		"Listen":              []string{listenAddr},
		"Peers":               []string{},
		"AdminListen":         "none",
		"IfName":              "none",
		"MulticastInterfaces": []any{},
		"AllowedPublicKeys":   keys,
		"GroupPassword":       p.GroupPassword,
		"NodeInfoPrivacy":     true,
	}
	data, err := json.MarshalIndent(conf, "", "  ")
	if err != nil {
		return err
	}
	if err := identity.WriteAtomic0600(outPath, data); err != nil {
		return err
	}
	fmt.Printf("Exported relay config with %d AllowedPublicKeys to %s.\n", len(keys), outPath)
	return nil
}

func cmdVerify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	var policyPath, adminHex string
	fs.StringVar(&policyPath, "policy", "org-lock.policy", "Signed org-lock.policy path")
	fs.StringVar(&adminHex, "admin-pub", "", "Optional 64-hex pinned Admin Ed25519 public key")
	_ = fs.Parse(args)

	pinned, err := org.ParsePinnedAdminKey(adminHex)
	if err != nil {
		return err
	}
	p, err := org.LoadAndVerifyPolicy(policyPath, pinned, nil)
	if err != nil {
		return err
	}
	fmt.Printf("VALID %s (%s) policy v%d: %d members, %d revoked, %d channels, %d relays\n",
		p.OrgName, p.OrgID, p.Version, len(p.Members), len(p.Revoked), len(p.Channels), len(p.Relays))
	return nil
}

func parseMemberToken(raw string) (identity.PublicBundle, error) {
	token := strings.TrimSpace(raw)
	if strings.HasPrefix(token, "@") {
		data, err := os.ReadFile(strings.TrimSpace(strings.TrimPrefix(token, "@")))
		if err != nil {
			return identity.PublicBundle{}, err
		}
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if line != "" && !strings.HasPrefix(line, "#") {
				token = line
				break
			}
		}
	}
	return identity.ParsePairingURI(token)
}

func saveEncryptedAdminKey(path string, priv ed25519.PrivateKey, pass []byte) error {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	nonce := make([]byte, chacha20poly1305.NonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	key := argon2.IDKey(pass, salt, 3, 64*1024, 4, chacha20poly1305.KeySize)
	defer identity.ZeroBytes(key)

	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return err
	}
	seed := priv.Seed()
	defer identity.ZeroBytes(seed)

	ct := aead.Seal(nil, nonce, seed, []byte(adminKeyAAD))
	blob, err := json.Marshal(adminKeyEnvelope{
		Version:    1,
		Salt:       salt,
		Nonce:      nonce,
		Ciphertext: ct,
	})
	if err != nil {
		return err
	}
	return identity.WriteAtomic0600(path, blob)
}

func loadAdminAndPolicy(keyPath, policyPath, passEnv string) (ed25519.PrivateKey, org.OrgPolicy, error) {
	pass, err := readAdminPassphrase(passEnv)
	if err != nil {
		return nil, org.OrgPolicy{}, err
	}
	defer identity.ZeroBytes(pass)

	rawKey, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, org.OrgPolicy{}, err
	}
	var env adminKeyEnvelope
	if err := json.Unmarshal(rawKey, &env); err != nil || env.Version != 1 || len(env.Salt) != 16 || len(env.Nonce) != chacha20poly1305.NonceSize {
		return nil, org.OrgPolicy{}, errors.New("corrupt admin key file")
	}
	k := argon2.IDKey(pass, env.Salt, 3, 64*1024, 4, chacha20poly1305.KeySize)
	defer identity.ZeroBytes(k)

	aead, err := chacha20poly1305.New(k)
	if err != nil {
		return nil, org.OrgPolicy{}, err
	}
	seed, err := aead.Open(nil, env.Nonce, env.Ciphertext, []byte(adminKeyAAD))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, org.OrgPolicy{}, errors.New("admin passphrase incorrect or key corrupted")
	}
	defer identity.ZeroBytes(seed)

	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)

	p, err := org.LoadAndVerifyPolicy(policyPath, pub, nil)
	if err != nil {
		identity.ZeroBytes(priv)
		return nil, org.OrgPolicy{}, err
	}
	return priv, p, nil
}

func readAdminPassphrase(passEnv string) ([]byte, error) {
	if passEnv != "" {
		v := os.Getenv(passEnv)
		if v == "" {
			return nil, fmt.Errorf("env %q is empty", passEnv)
		}
		return []byte(v), nil
	}
	if term.IsTerminal(int(os.Stdin.Fd())) {
		fmt.Fprint(os.Stderr, "Org Admin key passphrase: ")
		pw, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
		return pw, err
	}
	return nil, errors.New("passphrase required (--passphrase-env or interactive terminal)")
}
