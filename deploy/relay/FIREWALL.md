# KeyLine6 Private Relay Deployment & 3-Layer Corporate Firewall Guide

KeyLine6 clients connect **outbound only** via **QUIC over UDP** (`quic://host:port?key=<pubkey>`) to two independent private relays (**Relay A** and **Relay B**) and never expose listening sockets or join the public Yggdrasil mesh.

---

## 1. Two-Provider Relay Topology

Deploy **Relay A** and **Relay B** on two separate providers / regions (for example, Provider 1 in Chennai/Mumbai and Provider 2 in Bengaluru/Singapore) so mobile carrier packet loss, BGP flaps, or single-provider outages do not sever reachability.

1. Install `yggdrasil` (`v0.5.15`) on each relay host.
2. Generate a fresh relay keypair (`yggdrasil -genconf`) and extract its 64-hex Ed25519 public key (`yggdrasil -useconffile /etc/yggdrasil.conf -publickey`).
3. Copy `deploy/relay/yggdrasil.conf` (or generate one from `org-lock.policy` via `keyline6-admin export-relay-conf`) to `/etc/yggdrasil.conf` (`chmod 600 /etc/yggdrasil.conf`):
   - Keep `"Peers": []` (no public mesh peering).
   - Keep `"Listen": ["quic://0.0.0.0:9001"]` (UDP-only QUIC).
   - **Mandatory `"AllowedPublicKeys"`**: list every authorized client's 64-hex Ed25519 public key. *(Why mandatory? `GroupPassword` isolates end-to-end encrypted sessions, not peering/forwarding; `AllowedPublicKeys` stops unauthenticated internet scanners or rogue personal binaries from peering with or forwarding traffic through your relay.)*
   - Set `"GroupPassword"` to a strong random secret shared by your private group or organization policy.
   - Keep `"AdminListen": "none"`, `"IfName": "none"`, `"MulticastInterfaces": []`, and `"NodeInfoPrivacy": true`.

---

## 2. Relay Host UDP-Only Firewall Rules (Inbound `9001/udp`)

Allow **only** inbound `9001/udp` (plus your administrative SSH port if applicable). Do **not** open TCP `9001`, HTTP, or admin ports.

### Ubuntu / Debian (`ufw`)
```bash
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw allow 22/tcp comment "Admin SSH"
sudo ufw allow 9001/udp comment "KeyLine6 Yggdrasil QUIC Relay"
sudo ufw enable
sudo ufw status verbose
```

### Linux (`nftables`)
```nft
table inet keyline6_relay {
  chain input {
    type filter hook input priority filter; policy drop;
    iif "lo" accept
    ct state established,related accept
    tcp dport 22 accept
    udp dport 9001 accept
  }
  chain forward {
    type filter hook forward priority filter; policy drop;
  }
  chain output {
    type filter hook output priority filter; policy accept;
  }
}
```

### Windows Server / Host (`PowerShell` Administrator)
```powershell
New-NetFirewallRule `
  -DisplayName "KeyLine6 Yggdrasil QUIC Relay (UDP 9001)" `
  -Direction Inbound `
  -Protocol UDP `
  -LocalPort 9001 `
  -Action Allow
```

---

## 3. Enterprise 3-Layer Anti-Escape Containment

For corporate workstations, deploy **`keyline6-org`** (`-tags orgonly`) together with these three containment layers:

### Layer 1 — Compiled Lockdown + Build-Time Pinned Admin Public Key
Compile `keyline6-org` with `-tags orgonly` and your offline Organization Root Ed25519 public key pinned via `-ldflags`:
```bash
CGO_ENABLED=0 go build -tags orgonly -trimpath -buildvcs=false \
  -ldflags "-s -w -X keyline6/internal/org.PinnedAdminPubHex=<64-hex-admin-pub>" \
  -o keyline6-org ./cmd/keyline6
```
In a pinned `orgonly` build, `--lan-demo`, `--relay`, `--group-password`, `--org-policy`, `--org-admin-key`, and `/pair` are disabled/rejected fail-closed.

### Layer 2 — Read-Only OS System Deployment (Unprivileged Employee Runtime)
Install the binary and signed `org-lock.policy` into admin-owned read-only locations (runtime execution remains strictly unprivileged with zero OS TUN/routing/DNS modifications):
- **Windows:** `C:\Program Files\KeyLine6\keyline6-org.exe` and `C:\Program Files\KeyLine6\org-lock.policy` (NTFS ACLs: `Administrators`/`SYSTEM` Full Control, standard `Users` Read & Execute only).
- **Linux:** `/usr/local/bin/keyline6-org` (`0755 root:root`) and `/etc/keyline6/org-lock.policy` (`0644 root:root`, directory `0755 root:root`).

> [!IMPORTANT]
> **Honest Local-Admin/Root Boundary:** If an employee holds local `Administrator` (Windows) or `root` (Linux) privileges on their workstation, OS file permissions alone cannot stop them from replacing binaries or copying in a personal binary via USB. You **must** enforce **Layer 3 (Network Egress Allow-Listing)** on the corporate network/gateway firewall.

### Layer 3 — Corporate Egress Firewall (Allow-List Pinned Org Relay IP:Port UDP Only)
At the corporate gateway / workstation MDM firewall, allow **outbound UDP** strictly to your pinned Relay A and Relay B IP:port endpoints (plus required corporate DNS/NTP) and **drop all other outbound UDP** (including QUIC UDP `443` to external internet hosts) so even an unauthorized personal binary cannot tunnel out:

#### Linux Workstation / Gateway (`ufw` / `nftables`)
```bash
# UFW (example allowing only corporate DNS 53/udp and Pinned Relays 9001/udp)
sudo ufw default deny outgoing
sudo ufw allow out proto udp to <CORPORATE_DNS_IP> port 53
sudo ufw allow out proto udp to <RELAY_A_IP> port 9001 comment "Org Relay A QUIC"
sudo ufw allow out proto udp to <RELAY_B_IP> port 9001 comment "Org Relay B QUIC"
```

```nft
table inet keyline6_org_egress {
  chain output {
    type filter hook output priority filter; policy accept;
    oif "lo" accept
    ct state established,related accept
    ip daddr { <RELAY_A_IP>, <RELAY_B_IP> } udp dport 9001 accept
    ip daddr <CORPORATE_DNS_IP> udp dport 53 accept
    meta l4proto udp drop
  }
}
```

#### Windows Endpoint Firewall (`PowerShell` Administrator / GPO)
```powershell
# Permit outbound QUIC UDP strictly to Organization Relay A & Relay B
New-NetFirewallRule -DisplayName "KeyLine6 Org Relay A (UDP 9001)" -Direction Outbound -Protocol UDP -RemoteAddress <RELAY_A_IP> -RemotePort 9001 -Action Allow
New-NetFirewallRule -DisplayName "KeyLine6 Org Relay B (UDP 9001)" -Direction Outbound -Protocol UDP -RemoteAddress <RELAY_B_IP> -RemotePort 9001 -Action Allow
# Block any other outbound UDP/QUIC to external relays (keep local DHCP/corporate DNS exempted as required by IT policy)
```

---

## 4. Personal Mode Client Connection URIs

For **`keyline6-personal`** deployments, configure both pinned relays on the CLI (KeyLine6 appends `?maxbackoff=30s` automatically):

```text
--relay "quic://<relay-a-ip-or-host>:9001?key=<relay-a-64hex-pubkey>"
--relay "quic://<relay-b-ip-or-host>:9001?key=<relay-b-64hex-pubkey>"
--group-password "<SAME_STRONG_GROUP_PASSWORD>"
```
