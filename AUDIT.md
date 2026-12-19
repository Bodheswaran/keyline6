# KeyLine6 Dependency & Static Safety Audit Report

**Toolchain:** `go1.27.5 windows/amd64` (`CGO_ENABLED=0`, `-trimpath -buildvcs=false`)  
**Module Verification:** `go mod verify` -> `all modules verified` (zero new third-party dependencies added for Phase 7 Hybrid PQ, Phase 8 Organization Lockdown, or TUI mouse/popup modals; `crypto/mlkem` and `crypto/hkdf` come from Go 1.27.5 stdlib and mouse/modal handling uses existing `github.com/gdamore/tcell/v2`)  
**Cross-OS Static Analysis:** `go vet ./...` passed with zero warnings across all 8 OS/tag combinations (`windows/amd64` and `linux/amd64` x default, `-tags clionly`, `-tags orgonly`, `-tags "orgonly clionly"`).

---

## 1. Per-Target Dependency Audit (`go list -deps`)

| Target Binary | Build Tags | Total Packages | `runtime/cgo` / `C` | KeyLine6 `os/exec` | Transitive `os/exec` | TUN / `gVisor` / `netstack` |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| `keyline6-personal` (`windows/amd64`) | *(default)* | 334 | **0** | **0** | **0** | **0** |
| `keyline6-personal` (`linux/amd64`) | *(default)* | 337 | **0** | **0** | 2 transitive (see §3) | **0** |
| `keyline6-org` (`windows/amd64`) | `orgonly` | 336 | **0** | **0** | **0** | **0** |
| `keyline6-org` (`linux/amd64`) | `orgonly` | 338 | **0** | **0** | 2 transitive (see §3) | **0** |
| `keyline6-org` (`windows/amd64`) | `orgonly clionly` | 336 | **0** | **0** | **0** | **0** |
| `keyline6-org` (`linux/amd64`) | `orgonly clionly` | 338 | **0** | **0** | 2 transitive (see §3) | **0** |
| `keyline6-admin` (`windows/amd64`) | *(default)* | 293 | **0** | **0** | **0** | **0** |
| `keyline6-admin` (`linux/amd64`) | *(default)* | 294 | **0** | **0** | 1 transitive (see §3) | **0** |

---

## 2. Zero `cgo` & Zero OS/Network Intrusion Verification

- **`cgo` Check:** `runtime/cgo` and pseudo-package `C` are completely absent (`0`) across all `CGO_ENABLED=0` build targets (`keyline6-personal`, `keyline6-org`, `keyline6-admin`).
- **Zero TUN/TAP, `gVisor netstack`, Routing, DNS, or Proxy Check:** Scanning every resolved package graph returned **0** `gvisor|netstack|wintun|water` packages. KeyLine6 embeds `github.com/yggdrasil-network/yggdrasil-go v0.5.15` `src/core` (`core.Core`) strictly as an in-process `net.PacketConn` over outbound `quic://` UDP relays.

---

## 3. Zero-Shell & `os/exec` Verification

- **KeyLine6 Packages (`cmd/...`, `internal/...`):** **0** imports of `os/exec` and **0** calls to `cmd.exe`, `powershell.exe`, `sh`, `bash`, `schtasks`, `systemctl`, or `notify-send`. User-scoped Locked-Standby autostart in `internal/org` uses `golang.org/x/sys/windows/registry` (`HKCU\...\Run`) on Windows and pure-Go `os.WriteFile`/`os.Symlink` on Linux.
- **Windows Builds (`windows/amd64` across `personal`, `org`, `org+clionly`, `admin`):** `os/exec` is completely absent even from transitive dependencies (**0**).
- **Linux Builds (`linux/amd64`):** Two transitive third-party packages reference `os/exec` in their imports:
  1. `github.com/gdamore/tcell/v2/terminfo/dynamic` — fallback `infocmp` lookup if `$TERM` is not covered by static terminfo tables (`personal`, `org`).
  2. `github.com/godbus/dbus/v5` — `dbus-launch` autolaunch fallback if `DBUS_SESSION_BUS_ADDRESS` is unset (`personal`, `org`, `admin` via Secret Service keystore adapter).  
  KeyLine6 itself never invokes any subprocess on either OS.

---

## 4. `unsafe` Inventory

### KeyLine6 Source (`cmd/...`, `internal/...`)
Static scan confirms `internal/org`, `internal/protocol` (including `crypto/mlkem` hybrid PQ), `internal/transport`, `internal/outbox`, `internal/group`, `internal/sanitize`, `internal/tui` (`model.go`, `mouse.go`, `render.go`, `types.go`), `cmd/keyline6`, and `cmd/keyline6-admin` contain **0** uses of `unsafe`.
- **`linux/amd64` (all variants):** **0** uses of `unsafe` anywhere in KeyLine6 source.
- **`windows/amd64` (`-tags clionly` / `-tags "orgonly clionly"`):** Isolated to **2** small `//go:build windows` adapter files:
  - `internal/identity/keystore_windows.go` — `unsafe.Pointer` / `unsafe.Slice` solely to marshal `windows.DataBlob` and call `windows.LocalFree` for Windows DPAPI (`CryptProtectData` / `CryptUnprotectData`).
  - `internal/tui/clipboard_windows.go` — `unsafe.Pointer` solely for `kernel32.dll` `RtlMoveMemory` when copying the public pairing code via `user32.dll` `SetClipboardData` (zero shell calls).
- **`windows/amd64` (default / `orgonly` without `clionly`):** Isolated to **3** small `//go:build windows` adapter files:
  - `internal/identity/keystore_windows.go` (DPAPI `DataBlob` / `LocalFree`).
  - `internal/tui/clipboard_windows.go` (Win32 clipboard copy).
  - `internal/notify/notify_windows.go` (`//go:build windows && !clionly`) — direct WinRT COM (`combase.dll`) for optional toast notifications with zero PowerShell and zero `HKCU` registry writes. Running with `--cli-only` avoids activating WinRT COM at runtime; building with `-tags clionly` compiles `notify_windows.go` out completely.

---

## 5. Verification & Fuzz Summary

- **Unit & Integration Tests (Latest Full Run):**
  - `CGO_ENABLED=0 go test -count=1 ./...` — **PASS** across all **11** packages (`cmd/keyline6`, `cmd/keyline6-admin`, `internal/group`, `internal/identity`, `internal/notify`, `internal/org`, `internal/outbox`, `internal/protocol`, `internal/sanitize`, `internal/transport`, `internal/tui` including headless `tcell.SimulationScreen` mouse-click, wheel-scroll, toolbar, and popup modal tests).
  - `CGO_ENABLED=0 go test -tags orgonly -count=1 ./...` — **PASS** across all **11** packages (including `TestOrgOnlyToolbarAndModalLockdown`, `TestOrgOnlyRuntimeActionsBlocked`, and `-tags orgonly` flag lockdown verification).
- **Native Go Fuzz Runs (`-fuzztime=10s`, `CGO_ENABLED=0`, Phase 8 protocol/sanitizer check):**
  - `FuzzFrameDecode` (`./internal/protocol`): `309,119` executions in `12.230s` — **PASS**
  - `FuzzNoiseHandshakePacket` (`./internal/protocol`): `968,818` executions in `12.328s` — **PASS**
  - `FuzzSanitize` (`./internal/sanitize`): `3,644,637` executions in `11.525s` — **PASS**
