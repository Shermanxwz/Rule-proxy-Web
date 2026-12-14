[简体中文](README.md) | **English**

# RuleProxy Web

**RuleProxy Web** is a local desktop Web proxy control console and per-application routing runtime for **Windows and Linux**. Import your own Mihomo YAML configuration to select proxy nodes, test latency, run isolated zero-disruption peak speed tests, and launch per-app routed applications — **without installing TUN in either per-app or global mode**.

- **Current Version**: `0.4.11` (matches latest release [`v0.4.11`](https://github.com/Shermanxwz/Rule-proxy-Web/releases))
- **Core Runtime Stack**: Mihomo `1.19.32` + Windows compatibility mode ProxiFyre `2.6.4` (WinpkFilter `3.6.2.1`) + Linux `bubblewrap` network/PID namespace isolation
- **Licensing & Verification**: See [LICENSE](LICENSE), [THIRD-PARTY.md](THIRD-PARTY.md), and [Windows product acceptance reports](https://github.com/Shermanxwz/Rule-proxy-Web/tree/main/verification/windows-2026-10-16/proxifyre-product). Always verify `SHA256SUMS.txt` before installing release packages.

---

## Key Features

- **Streamlined Single-Page Desktop Console (0.4.10–0.4.11)**:
  - Unified top status & start/stop control bar (active node pill, 1-click copy for local proxy address, routing scope toggle, collapsible backend capabilities), paired with a 3-column node/speedtest grid and compact 2-column App Launcher.
  - Built-in **Light / Dark / System** 3-state theme switcher using pure local CSS variables and `localStorage` under a strict local CSP with zero external asset dependencies.
  - Low-frequency YAML import (with drag-and-drop) and installed app discovery auto-collapse once configured.
- **Zero-Disruption Isolated Peak Speedtest (0.4.9)**:
  - `POST /api/node-speedtest` spins up an isolated `127.0.0.1` listener with a per-session random auth credential and hidden Mihomo selector (`RuleProxySpeedtest`), measuring concurrent dual-stream peak download and upload speeds (0.5s sliding window, pure Python stdlib) **without ever switching or interrupting your active main node (`RuleProxySelected`)**.
  - Supports per-node Latency / Speedtest buttons as well as sequential One-Click Speedtest across all nodes with instant cancellation.
- **Two Routing Scopes (Zero TUN)**:
  - **Per-App Mode (Default)**: Windows compatibility mode forwards selected executable paths transparently via **ProxiFyre**; Linux isolates each app inside a dedicated **bubblewrap network/PID namespace** bridged to the local proxy.
  - **Global Mode**: Points only the current user's system proxy (`WinINet` on Windows / GNOME `gsettings` on Linux) to the local core — no TUN interface, no routing-table edits, and no DNS overrides. An independent same-user watchdog restores the original system proxy on exit or unexpected crashes.
- **Cross-Platform Web App Multi-Window & Original Profile Sharing (0.4.5–0.4.11)**:
  - Auto-discovers installed Chromium-based Web Apps on both Windows and Linux, with optional **explicit original profile sharing** (strictly verifying install channel, user data root, and profile without copying credential databases).
  - Both platforms support launching multiple independent windows via the panel's **New Window ↗** button or repeated desktop shortcut clicks (Linux per-app sandboxes use a restricted host-to-sandbox control channel in `namespace_helper.py` without breaking network isolation or profile locks).
- **Desktop-Grade Reliability & Low Overhead (0.4.8)**:
  - Windows sleep/wake resilience (sleep-jump-aware active timers, bounded retry on transient pipe jitter, 3-strike timeout threshold before fault shutdown).
  - Seamless handoff (`POST /api/promote`) between shortcut-hosted panels and resident autostart panels on port `8879`, plus throttled WFP/TCP table polling cutting background overhead by ~80%.

---

## Architecture & Tech Stack

| Component | Implementation & Details |
| --- | --- |
| **Control Backend & HTTP API** | Python 3.14 (Windows embeddable runtime / Linux system Python) + PyYAML 6.0.3, stdlib HTTP server (`ruleproxy/server.py`, `manager.py`, `speedtest.py`) |
| **Web Console Frontend** | Vanilla HTML / CSS / JavaScript (`web/index.html`, `app.js`, `style.css`), strict local CSP, zero external CDN or font dependencies |
| **Proxy Core** | Mihomo `1.19.32` (TUN disabled; separate `RuleProxySelected` main selector and `RuleProxySpeedtest` isolated speedtest selector) |
| **Windows Per-App Forwarding** | ProxiFyre `2.6.4` + WinpkFilter driver (compatibility mode) + optional experimental SYSTEM-service WFP Outbound Guard with automatic verified `127.0.0.1` path-group loopback allowance |
| **Linux Per-App Isolation** | `bubblewrap` dedicated network/PID namespaces + `namespace_helper.py` control bridge + `xdg-dbus-proxy` keyring bridge + Ubuntu AppArmor profiles (`apparmor/`) |
| **System Proxy Recovery** | `WinINet` (Windows) / `gsettings` (Linux) snapshots with independent recovery watchdog (`system_proxy_watchdog.py`, `Recover-Windows-Network.cmd`) |
| **Automated Cross-Platform CI** | GitHub Actions smoke & regression suite across real Ubuntu and Windows runners (`.github/smoke_panel.py`, DOM contract tests, unit tests) |

---

## Quick Start

### Windows
1. Download the release package and verify `SHA256SUMS.txt` (or clone the repository).
2. Run **`Setup-Windows.cmd`** to initialize the runtime and driver prerequisites.
3. Run **`Start-Windows.cmd`** (or use the desktop shortcut) to open the local Web console (`http://127.0.0.1:8879`), import your Mihomo YAML, pick a node, and add apps.
4. If you ever need manual system proxy restoration after an abnormal exit, run **`Recover-Windows-Network.cmd`**.

### Linux (Ubuntu / Desktop Distros)
```bash
# 1. Install runtime & isolation dependencies (bubblewrap, xdg-dbus-proxy, optional AppArmor profiles)
bash setup-linux.sh

# 2. Launch the local Web console
bash start-linux.sh
```

---

## Scope Boundaries & Engineering Notes

- **Windows Compatibility Boundary**: Windows mode routes selected applications through your chosen proxy node, but **does not provide Linux-equivalent DNS, child-process, or leak-proof fault isolation**. Earlier Windows "isolated network" experiments were removed in `0.4.0` due to OS DNS/WMI service bypasses and browser compatibility failures.
- **Windows Outbound Guard (Experimental, Off by Default)**: Available under Advanced Network Settings; enforces persistent WFP rules blocking direct/UDP/IPv6 traffic for selected path groups while dynamically permitting verified same-group, same-user `127.0.0.1` TCP loopback. **Mutually exclusive with ProxiFyre transparent forwarding** — enable only for apps that natively talk to local HTTP/SOCKS proxies.
- **No Bundled Nodes or Cloud Telemetry**: No user YAML, subscriptions, node credentials, or browser profiles are included; all configuration stays strictly local.
- See [CHANGELOG.md](CHANGELOG.md), [THIRD-PARTY.md](THIRD-PARTY.md), and `verification/` for full release history and empirical test evidence.
