# KeyLine6 (v5)

**Pure-Go (`CGO_ENABLED=0`) • Zero-TUN Userspace `200::/7` IPv6 Overlay • Hybrid Post-Quantum (`X25519 + ML-KEM-768`) • Clickable CMD TUI • Build-Locked Enterprise Mode**

![Go CGO_ENABLED=0](https://img.shields.io/badge/Go-CGO__ENABLED%3D0-00ADD8?style=flat-square&logo=go)
![Platform Windows & Linux](https://img.shields.io/badge/Platform-Windows%20%26%20Linux-2b3137?style=flat-square)
![Crypto Noise_IK + ML-KEM-768](https://img.shields.io/badge/Crypto-Noise__IK%20%2B%20ML--KEM--768-2ea44f?style=flat-square)
![Network Zero OS TUN/TAP](https://img.shields.io/badge/Network-Zero%20OS%20TUN%2FTAP-0366d6?style=flat-square)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow?style=flat-square)](LICENSE)

KeyLine6 is a zero-footprint, end-to-end encrypted peer-to-peer terminal text messenger built in pure Go. It solves the friction and privilege risks of traditional VPNs and mesh clients by embedding `yggdrasil-go` directly inside process userspace over `net.PacketConn`—giving each node a cryptographically derived `200::/7` overlay identity without installing OS TUN/TAP drivers, modifying kernel routing tables, changing DNS, invoking external shells, or requiring Administrator/`root` privileges.

---

## Core Features & Security Architecture

- **Userspace `200::/7` Overlay:** Embeds `github.com/yggdrasil-network/yggdrasil-go v0.5.15` (`core.Core`) directly via `net.PacketConn`—zero OS TUN/TAP adapters, zero kernel route edits, zero `gVisor netstack`, and zero admin/root setup.
- **Hybrid Post-Quantum Cryptography:** Single Ed25519 root keypair derives the node's `200::/7` IPv6 identity and signs a dedicated X25519 Noise static key (`"p2pchat-noise-binding-v1"`), combined with NIST FIPS 203 **ML-KEM-768** (`crypto/mlkem` + `crypto/hkdf` from Go `1.27.5` stdlib) for quantum-resistant forward secrecy (`[PQ: X25519+ML-KEM-768]`). Peers are authenticated strictly by full Ed25519 public key + verified X25519 binding + `/revoke` tombstones—never by IPv6 address alone.
- **Traffic & Protocol Hardening:** Single-datagram framing (`<= min(4096 B, PacketConn.MTU())`, zero fragmentation), coarse bucket padding (`256 B / 1 KB / 4 KB`), persisted TAI64N replay checks (`±5 min` clock-skew guard), stateless HMAC-SHA256 MAC cookie load-shedding, 256-bit WireGuard-style sliding-window nonces, deterministic ANSI/bidi terminal sanitization, RAM-only chat history, and an HKDF-SHA256 ChaCha20-Poly1305 encrypted offline outbox persisted via atomic `0600` files.
- **Clickable CMD/Terminal Interface (`tcell/v2`):** Classic dark CMD aesthetic with automatic ASCII border fallback for legacy `cmd.exe`, mouse-click Contacts/#Groups rail, scroll-wheel transcript, hit-tested toolbar (`[My Code]`, `[+ Pair]`, `[+ Group]`, `[Outbox]`, `[Retry]`, `[Quit]`), popup modals, all 13 slash commands (`/connect`, `/pair`, `/retry`, `/startover`, `/group`, `/outbox`, `/revoke`, `/rotate`, `/notify`, `/peers`, `/status`, `/clear`, `/quit`), plus `--no-mouse`, `--plain`, and `--no-color` modes.
- **Enterprise Lockdown (`-tags orgonly`):** Strict two-binary split (`keyline6-personal` vs. `keyline6-org`, which compiles out `--lan-demo`, custom `--relay` overrides, and ad-hoc external `/pair`, and hides blocked buttons in the toolbar) paired with an offline provisioning CLI (`keyline6-admin`) enforcing 4 role-scoped topologies (`direct` 1:1, `broadcast` 1:N, `report` N:1, `team` N:N) via Ed25519-signed `org-lock.policy` manifests (`"p2pchat-org-policy-v1"`) and monotonic `PolicyVersion` anti-rollback.

---

## Deployment Architecture Diagrams

### Mode A — Same-Subnet LAN Demo (`--lan-demo`)

![KeyLine6 Same-Subnet LAN Demo Architecture](images/Diagram%20%281%29.png)

In `--lan-demo` mode, peers on a shared Layer-2 LAN or bridged VM subnet discover one another via IPv6 multicast (`ff02::/16`) and exchange single-datagram hybrid post-quantum (`X25519 + ML-KEM-768`) frames directly peer-to-peer with no external relay server and zero changes to host OS interfaces or routing tables (**verified live between Windows 11 and Kali Linux**).

### Mode B — Over-the-Internet / Cross-ISP Relay (`--relay`)

![KeyLine6 Over-the-Internet Relay Architecture](images/Diagram%20%282%29.png)

To communicate across separate ISPs, home/office Wi-Fi NAT, or cellular `4G/5G` CGNAT, both endpoints establish **outbound-only QUIC-over-UDP tunnels** (`UDP 9001`) to a self-hosted private relay configured from [`deploy/relay/yggdrasil.conf`](deploy/relay/yggdrasil.conf) with pinned `?key=<RELAY-PUBKEY>` identity verification, mandatory `AllowedPublicKeys` allow-listing, and `Peers: []` isolation. The relay sees only opaque encrypted transit packets—never plaintext—while preserving each client's `200::/7` identity across IP roaming and distributing signed `org-lock.policy` configurations in enterprise mode.

---

## Quick Start & Usage

### 1. Personal LAN Demo (Windows 11 & Kali Linux)

Run on two terminals locally or across two machines on a shared L2 subnet/bridged VM network:

- **Windows 11:**
  ```powershell
  .\dist\keyline6-personal-windows-amd64.exe --lan-demo --data-dir .\tmp-nodeA
  ```
- **Kali Linux / Ubuntu:**
  ```bash
  chmod +x ./keyline6-personal-linux-amd64 && ./keyline6-personal-linux-amd64 --lan-demo --data-dir ./tmp-nodeB
  ```

*(Pass `--group-password "<shared-secret>"` on both peers to isolate LAN multicast discovery, then swap codes with `[My Code]` and `[+ Pair]`.)*

### 2. Over-the-Internet Relay Mode

Deploy one or two private relays using [`deploy/relay/yggdrasil.conf`](deploy/relay/yggdrasil.conf) and the UDP-only rules in [`deploy/relay/FIREWALL.md`](deploy/relay/FIREWALL.md), then launch both endpoints with your pinned relay URIs:

```powershell
.\dist\keyline6-personal-windows-amd64.exe `
  --relay "quic://<RELAY-IP>:9001?key=<RELAY-PUBKEY>" `
  --group-password "<STRONG-SHARED-GROUP-PASSWORD>"
```

### 3. Enterprise Lockdown Sanity Check

Verify that the `-tags orgonly` build completely compiles out ad-hoc/demo escape flags:

```powershell
.\dist\keyline6-org-windows-amd64.exe --lan-demo
```

Expected fail-closed output:
```text
flag provided but not defined: -lan-demo
```

### 4. Binary Integrity Verification

Verify release binaries against [`dist/SHA256SUMS.txt`](dist/SHA256SUMS.txt):

- **Linux:**
  ```bash
  sha256sum -c dist/SHA256SUMS.txt --ignore-missing
  ```
- **Windows PowerShell:**
  ```powershell
  Get-ChildItem dist\keyline6-* | ForEach-Object { "$((Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLower())  $($_.Name)" }
  Get-Content dist\SHA256SUMS.txt
  ```

---

## Live Verification & Output Gallery

### 1. Local 2-Terminal Hybrid PQ Chat (Windows 11)

![Local 2-Terminal Hybrid PQ Chat on Windows 11](images/Output%20%285%29.png)

Two independent local KeyLine6 instances running side-by-side on Windows 11 with distinct Ed25519-derived `200::/7` identities (`204:b975:7941:a570:f595:219b:38be:693c` <-> `200:1a97:4444:a41d:5e30:268:c696:dd2d`), active `[PQ: X25519+ML-KEM-768]` session banners, live `[✓]` ACK delivery badges, `Outbox:0 | RAM-ONLY`, and the clickable CMD footer toolbar (`[My Code] [+ Pair] [+ Group] [Outbox] [Retry] [Quit]`).

- **What This Proves:** End-to-end hybrid PQ `Noise_IK` key exchange, live ACK receipt tracking, and interactive CMD mouse/keyboard TUI operate cleanly in pure userspace on Windows 11.

### 2. Enterprise Org Lockdown (`-tags orgonly`)

![Enterprise Org Lockdown Flag Rejection](images/Output%20%286%29.png)

Running `.\dist\keyline6-org-windows-amd64.exe --lan-demo` exits immediately with `flag provided but not defined: -lan-demo` and prints only enterprise-permitted flags (`-org-policy`, `-org-admin-key`, `-autostart`, `-show-id`, etc.).

- **What This Proves:** Personal/LAN/custom-relay escape flags are excluded at compile time under `-tags orgonly`, enforcing fail-closed enterprise containment.

### 3. Cross-OS Live Chat (Windows 11 <-> Kali Linux)

![Cross-OS Chat Windows 11 Side](images/Output%20%288%29.png)

![Cross-OS Chat Kali Linux Side](images/Output%20%289%29.png)

Live bidirectional hybrid PQ messaging between **Windows 11** (`201:fac2:fb6:934f:f7ba:93de:31f7:6204`, paired with `[peer#af95]`) and **Kali Linux** (`200:a0d4:225f:b53e:b2cb:cad6:a7c0:8dd6`, paired with `[peer#414f]`) showing symmetric `Connected Noise_IK session ... [PQ: X25519+ML-KEM-768]`, `[✓]` delivery confirmations, and `Outbox:0 | RAM-ONLY` on both platforms.

- **What This Proves:** Cross-OS wire interoperability (`windows/amd64` <-> `linux/amd64`) of KeyLine6's hybrid PQ `Noise_IK` protocol, framing, and embedded Yggdrasil `PacketConn` transport.

### 4. Zero-TUN / Zero-OS-Route Proof (`ipconfig /all` & `ip a && ip route`)

![Windows 11 ipconfig /all Zero-TUN Proof](images/Output%20%281%29.png)

![Kali Linux ip a and ip route Zero-TUN Proof](images/Output%20%2811%29.png)

Live host OS network inspection captured while both endpoints were actively exchanging `Noise_IK` messages: **Windows 11** (`ipconfig /all` on `DESKTOP-2S9DVMD`) shows only `Ethernet0: 192.168.12.128` with `IP Routing Enabled: No`, and **Kali Linux** (`ip a && ip route`) shows only `lo`, `eth0: 192.168.12.129/24`, and the single default gateway `192.168.12.2`.

- **What This Proves:** KeyLine6 operates completely inside process userspace with zero virtual TUN/TAP adapters (`tun0`, `wintun`, `ygg0`) and zero `200::/7` routes added to either OS kernel.

### 5. Packet-Level Confidentiality (`tshark -x`)

![Kali Linux tshark -x Encrypted Capture](images/Output%20%283%29.png)

Live `tshark -x` hex capture on Kali `eth0` captured during active chat delivery (`[06:15:05] you -> [peer#414f]: LOP [✓]`), showing scrambled ciphertext bytes (`fe80::` / `ff02::` link traffic and opaque encrypted frame bytes) with zero readable message plaintext on the wire.

- **What This Proves:** Application messages are encrypted end-to-end before hitting the wire and never leak readable chat payloads on the network interface.

### Verification Summary Table

| Verification Item | Verified Platform(s) | Key Observation | Proof Artifact |
| :--- | :--- | :--- | :--- |
| Local 2-Terminal Hybrid PQ Chat | Windows 11 | Dual `200::/7` identities, `[PQ: X25519+ML-KEM-768]`, `[✓]` receipts, clickable toolbar | [images/Output (5).png](images/Output%20%285%29.png) |
| Enterprise Org Lockdown | Windows 11 (`-tags orgonly`) | `--lan-demo` rejected (`flag provided but not defined: -lan-demo`) | [images/Output (6).png](images/Output%20%286%29.png) |
| Cross-OS Live Chat | Windows 11 <-> Kali Linux | Bidirectional delivery between `201:fac2:...` and `200:a0d4:...`, `Outbox:0 \| RAM-ONLY` | [images/Output (8).png](images/Output%20%288%29.png), [images/Output (9).png](images/Output%20%289%29.png) |
| Zero-TUN / Zero-OS-Route Proof | Windows 11 & Kali Linux | Only `Ethernet0` / `eth0` present; `IP Routing Enabled: No`; no `200::/7` kernel routes | [images/Output (1).png](images/Output%20%281%29.png), [images/Output (11).png](images/Output%20%2811%29.png) |
| Packet-Level Confidentiality | Kali Linux (`tshark -x` on `eth0`) | Scrambled hex payload bytes during `LOP [✓]` delivery; zero plaintext leaked | [images/Output (3).png](images/Output%20%283%29.png) |

---

## Automated Testing, Fuzzing, Audit & Release Binaries

Full static safety and verification results are recorded in [`AUDIT.md`](AUDIT.md) and [`dist/SHA256SUMS.txt`](dist/SHA256SUMS.txt):

- **Cross-OS Static Vet (`CGO_ENABLED=0 go vet ./...`):** Passed with **0 warnings** across all **8** OS/tag targets (`windows/amd64` and `linux/amd64` × `default`, `-tags clionly`, `-tags orgonly`, `-tags "orgonly clionly"`).
- **Full Unit & Integration Suites (`CGO_ENABLED=0 go test -count=1 ./...` & `-tags orgonly`):** Passed across all **11** packages (`cmd/keyline6`, `cmd/keyline6-admin`, `internal/group`, `internal/identity`, `internal/notify`, `internal/org`, `internal/outbox`, `internal/protocol`, `internal/sanitize`, `internal/transport`, `internal/tui`), including headless `tcell.SimulationScreen` mouse-click, scroll-wheel, toolbar, and popup modal tests.
- **Bounded Native Go Fuzzing (`-fuzztime=10s`, `CGO_ENABLED=0`):** **4,922,574** combined executions (**0 crashes/panics**) across `FuzzFrameDecode` (`309,119` execs), `FuzzNoiseHandshakePacket` (`968,818` execs), and `FuzzSanitize` (`3,644,637` execs).
- **Dependency & Supply-Chain Audit ([`AUDIT.md`](AUDIT.md)):** `go mod verify` passed (`all modules verified`); **0** `runtime/cgo`/`C` packages, **0** TUN/TAP/`gVisor`/`netstack` packages, **0** `os/exec` calls in KeyLine6 source (`0` transitive `os/exec` on Windows; Linux retains only upstream `terminfo/dynamic` and `godbus/dbus/v5` fallbacks), and **0** `unsafe` usage outside three small Windows-only OS adapter files (`keystore_windows.go`, `clipboard_windows.go`, and `!clionly` `notify_windows.go`).
- **Prebuilt Release Binaries (`dist/`, verified in [`dist/SHA256SUMS.txt`](dist/SHA256SUMS.txt)):**
  - `keyline6-personal-windows-amd64.exe` (`12,484,096 B`) & `keyline6-personal-windows-amd64-clionly.exe` (`12,469,248 B`)
  - `keyline6-personal-linux-amd64` (`12,562,592 B`) & `keyline6-personal-linux-amd64-clionly` (`12,558,496 B`)
  - `keyline6-org-windows-amd64.exe` (`12,515,840 B`) & `keyline6-org-windows-amd64-clionly.exe` (`12,499,968 B`)
  - `keyline6-org-linux-amd64` (`12,587,168 B`) & `keyline6-org-linux-amd64-clionly` (`12,587,168 B`)
  - `keyline6-admin-windows-amd64.exe` (`8,218,112 B`) & `keyline6-admin-linux-amd64` (`8,056,992 B`)

---

## Repository Structure & Building From Source

```text
keyline6/
├── cmd/
│   ├── keyline6/          # Personal (!orgonly) & Enterprise Lockdown (-tags orgonly) client
│   └── keyline6-admin/    # Offline Org Admin CLI (policy signing, enrollment, revocation)
├── internal/
│   ├── identity/          # Ed25519 root, 200::/7 IPv6, Argon2id+AEAD keystore, /pair, /revoke, /rotate
│   ├── protocol/          # Hybrid X25519 + ML-KEM-768 Noise_IK, TAI64N, cookies, sliding-window nonces
│   ├── transport/         # Embedded yggdrasil-go v0.5.15 core.Core PacketConn, QUIC relay validation
│   ├── outbox/            # HKDF-AEAD atomic 0600 outbox, 128-bit MsgID ACKs, receiver dedup cache
│   ├── group/             # Serverless <=16-member pairwise groups & signed roster frames
│   ├── org/               # "p2pchat-org-policy-v1" verifier, 4 role-enforced topologies, org autostart
│   ├── sanitize/          # ANSI escape, C0/C1 control, bell, CR & Unicode bidi override stripper
│   ├── notify/            # --cli-only visual alerts, WinRT COM (Windows), D-Bus (Linux)
│   └── tui/               # 4-pane tcell/v2 TUI, mouse hitboxes, popup modals, --plain & ASCII modes
├── deploy/relay/          # Private Yggdrasil relay config template & 3-layer firewall guide
├── dist/                  # SHA256SUMS.txt (and release build output directory)
├── images/                # Architecture diagrams & live verification screenshots
├── scripts/               # PowerShell cross-compilation automation (build.ps1)
├── AUDIT.md               # Static safety, dependency, cgo, os/exec & unsafe audit report
├── LICENSE                # MIT License
├── Makefile               # Reproducible CGO_ENABLED=0 build & test targets
└── README.md
```

### Build Commands (`CGO_ENABLED=0`)

Requires **Go 1.27.5+** (for stdlib `crypto/mlkem` and `crypto/hkdf`):

```bash
# Personal binaries (Windows & Linux)
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -buildvcs=false -ldflags "-s -w" -o dist/keyline6-personal-windows-amd64.exe ./cmd/keyline6
CGO_ENABLED=0 GOOS=linux   GOARCH=amd64 go build -trimpath -buildvcs=false -ldflags "-s -w" -o dist/keyline6-personal-linux-amd64       ./cmd/keyline6

# Enterprise lockdown binaries (-tags orgonly; optionally pin Admin key via -X keyline6/internal/org.PinnedAdminPubHex=<64-hex>)
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -tags orgonly -trimpath -buildvcs=false -ldflags "-s -w" -o dist/keyline6-org-windows-amd64.exe ./cmd/keyline6
CGO_ENABLED=0 GOOS=linux   GOARCH=amd64 go build -tags orgonly -trimpath -buildvcs=false -ldflags "-s -w" -o dist/keyline6-org-linux-amd64       ./cmd/keyline6

# Offline Org Admin CLI
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -buildvcs=false -ldflags "-s -w" -o dist/keyline6-admin-windows-amd64.exe ./cmd/keyline6-admin
CGO_ENABLED=0 GOOS=linux   GOARCH=amd64 go build -trimpath -buildvcs=false -ldflags "-s -w" -o dist/keyline6-admin-linux-amd64       ./cmd/keyline6-admin
```

On Windows PowerShell, `.\scripts\build.ps1 -Task build-all` builds all 10 binaries and regenerates `dist/SHA256SUMS.txt`.

---

## Known Limitations & Honest Scope

- **Live Cross-OS Test Scope:** Live cross-OS testing (`Windows 11` <-> `Kali Linux`) and packet capture verification were performed over `--lan-demo` (same-subnet Layer-2 multicast discovery). Cross-ISP / Wi-Fi <-> `4G/5G` roaming uses the same compiled binary with `--relay` pointing to a self-hosted private QUIC relay ([`deploy/relay/yggdrasil.conf`](deploy/relay/yggdrasil.conf)), verified end-to-end in loopback QUIC integration tests rather than a live multi-ISP WAN deployment.
- **Userspace `200::/7` Identity Scope:** Because KeyLine6 deliberately creates no OS TUN/TAP interface and edits no kernel routes, `200::/7` addresses are application-level userspace overlay identities and cannot be reached directly by external tools such as `ping`, `curl`, or web browsers.
- **Endpoint & Relay Threat Boundaries:** Transport and post-quantum encryption protect data in transit and queued at rest (HKDF-AEAD outbox), while unlocked session keys and active transcripts reside in process RAM until `/quit`. Compromised endpoint OS kernels, malicious local workstation Administrators/`root` users, and traffic-timing metadata visible to relay operators fall outside transport-layer encryption protection.

---

## Acknowledgments & Built With

KeyLine6 was designed, built, tested, and documented with assistance from **Antigravity** and **Gemini** (Google AI), alongside foundational open-source software:
- [`yggdrasil-network/yggdrasil-go`](https://github.com/yggdrasil-network/yggdrasil-go) (`v0.5.15`) — userspace compact-routing overlay (`core.Core` / `net.PacketConn`)
- [`flynn/noise`](https://github.com/flynn/noise) — Noise Protocol Framework (`Noise_IK`)
- [`gdamore/tcell/v2`](https://github.com/gdamore/tcell) — cross-platform terminal UI, legacy console support, and mouse input
- Go `1.27.5` standard library — `crypto/mlkem` (NIST FIPS 203 ML-KEM-768) and `crypto/hkdf`

---

## License

This project is licensed under the [MIT License](LICENSE).
