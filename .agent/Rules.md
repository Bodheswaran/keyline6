# KeyLine6 Architecture & Security Guardrails (v4 Locked)

1. Language & Build Hygiene
   - Write strictly in Go targeting `CGO_ENABLED=0` for both Windows and Linux.
   - Pin all dependencies in `go.mod` and verify with `go.sum` (`go mod verify`).
   - Do not invent custom cryptographic primitives, custom handshakes, or custom IPv6/TCP stacks.
   - Minimize `unsafe` usage; isolate any unavoidable OS API calls (WinRT COM / keyring) behind tiny, reviewable adapters.

2. Zero OS / Network Intrusion
   - Do NOT create OS TUN/TAP adapters, modify host routing tables, touch DNS settings, or require Admin/root privileges.
   - Do NOT embed `gVisor netstack` or any userspace TCP/IP stack; run Noise_IK datagrams directly over `yggdrasil-go` `core.Core` (`net.PacketConn`).
   - Never add SOCKS proxying, port forwarding, or packet forwarding to the local LAN.

3. Cryptography & Identity Invariants
   - Single Ed25519 root keypair derives the `200::/7` Yggdrasil IPv6 address and signs the dedicated X25519 Noise_IK static public key using the domain-separated transcript:
     `"p2pchat-noise-binding-v1" || ed25519_pub || x25519_pub || created_at_unix`.
   - Always authenticate peers by full Ed25519 public key + verified X25519 binding — NEVER authorize by IPv6 address alone.
   - Enforce Noise_IK (Curve25519 + ChaCha20-Poly1305 + SHA-256) with persisted per-peer TAI64N timestamp replay protection (±5 min skew bound), stateless MAC cookie load-shedding, per-source handshake rate limits, bounded retries (5 attempts), and 15s half-open state expiry.
   - Enforce single-datagram framing only (wire frame <= min(4096 B, PacketConn.MTU()), zero fragmentation) padded into fixed buckets: 256 B, 1024 B, or 4096 B.

4. Storage, Sanitization & Zero-Shell Rule
   - Wrap the Ed25519 root key blob with Argon2id + AEAD passphrase encryption on BOTH Windows and Linux before storing in OS key storage (DPAPI / Secret Service) or `0600` local fallback file. Zero sensitive key buffers on exit.
   - Derive the sender-side encrypted outbox AEAD key via HKDF with a distinct domain label from the unlocked root secret.
   - Keep received chat history and scrollback strictly RAM-only by default.
   - Strip all ANSI CSI/OSC escape sequences, C0/C1 control chars, carriage returns, bells, and Unicode bidi overrides from untrusted peer input BEFORE rendering or notifying.
   - NEVER invoke a shell (`cmd.exe`, `powershell.exe`, `sh`, `bash`, `notify-send`) for notifications or any other operation. Keep desktop notifications optional behind a clean interface with `--cli-only` support.