<div align="center">
  <img src="assets/logo.png" width="96" height="96" alt="Kuroshio Logo" />
  <h1>Kuroshio (黑潮)</h1>
  <p><strong>Declarative Full-Stack Proxy Cluster Orchestrator &amp; Pure-Rust Ops Console</strong></p>
  <p>One <code>cluster.toml</code> drives 1 Landing + 0..N Tiered Relays · Built for AI Coding Agents &amp; Resilient Cross-Border Links</p>
  <p>
    <a href="https://github.com/ZiPengWei/kuroshio/actions/workflows/ci-release.yml"><img src="https://github.com/ZiPengWei/kuroshio/actions/workflows/ci-release.yml/badge.svg" alt="CI &amp; Release" /></a>
    <a href="https://github.com/ZiPengWei/kuroshio/releases"><img src="https://img.shields.io/github/v/release/ZiPengWei/kuroshio?include_prereleases&amp;label=Release" alt="Release" /></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="MIT License" /></a>
    <img src="https://img.shields.io/badge/Console-Pure%20Rust%20(~1.4MB)-orange.svg" alt="Pure Rust Console" />
    <img src="https://img.shields.io/badge/CLI-Python%203.9%2B%20Zero--Dep-3776ab.svg" alt="Zero-Dep Python CLI" />
  </p>
  <p><a href="README.md">简体中文</a> | <strong>English</strong></p>
  <p>
    <a href="#core-highlights">Highlights</a> |
    <a href="#system-architecture">Architecture</a> |
    <a href="#quick-start">Quick Start</a> |
    <a href="#clustertoml-configuration-reference">Configuration</a> |
    <a href="#pure-rust-ops-console">Ops Console</a> |
    <a href="#optional-client-ai-acceleration-suite">Client Suite</a> |
    <a href="#zero-plaintext-streaming-encrypted-backup">Backup</a>
  </p>
  <p><img src="assets/banner.png" width="100%" alt="Kuroshio Architecture Hero Banner" /></p>
</div>

---

> **Kuroshio (黑潮)** is a zero-hardcode, declarative, production-grade proxy cluster orchestrator and observability suite. Maintain a single local `cluster.toml` to deploy an overseas native landing VPS, `0..N` tiered relay VPSs, Cloudflare 3-ISP preferred edge routing, an Anti-CN geo-poisoning guard, a ~`1.4 MB` statically linked pure-Rust Ops Console, and an optional client-side AI Coding Agent acceleration suite.

---

## Core Highlights

- **Single-File Declarative Orchestration & Auto Geo-Detection**: One `cluster.toml` defines domains, any overseas landing VPS (US/SG/DE/JP/HK/KR/EU, etc.), `0..N` tiered relays, Cloudflare DNS/mTLS, routing policies, multi-channel notifications, and client settings. Zero hardcoded region names — `AUTO` / `auto` fields auto-detect country/region codes, Unicode flag emojis, and nearest Cloudflare IATA `colo` during `./deploy.py detect`, `apply`, and at runtime.
- **Seamless Dual-Topology Scaling (`0` to `N` Relays)**:
  - **Single-Node Solo Mode (`0` relays)**: Deploy with just 1 overseas VPS — complete with `VLESS + Reality (Vision)`, `Hysteria2` port-hopping, Cloudflare 3-ISP preferred edge fallback, 5-ecosystem Anti-CN guard, and the pure-Rust Ops Console.
  - **Tiered Relay Pool Mode (`1 Landing + N Relays`)**: Mix dual-stack DNAT relays (`dual_stack_dnat`) and IPv4 VPC/NAT bridge relays (`ipv4_nat_bridge`). Includes a `4×384KB` steady-state tail bandwidth prober with warm hysteresis (`confirm_enter` / `confirm_exit`), optional **`ai_exclusive`** mode (defaults to `false` so unlimited 30M backup relays still serve low-latency browsing; set `true` to block `/probe/relay-204` only), and **dynamic Hysteria2 Brutal rate rewriting** tied to the active relay tier. `⚡ 自动最优` and `🛡️ AI 零丢包自动容灾` use strict `fallback` ordering (**Relay → Direct Landing Hy2/Reality → CF Preferred last resort**) so empty-ping Cloudflare WS cannot hijack browsing or AI traffic.
- **Ultra-Light Pure-Rust Static Ops Console (`kuroshio-console`)**:
  - Compiles to a **`~1.4 MB`** static musl binary, runs at **`< 2 MB` RSS**, requires zero external database, and serves a single-file vanilla JS + inline SVG UI (Light Washi / Dark Ink dual themes).
  - **Dynamic `1+N` Traffic Ledger**: Supports monthly billing cycles, daily-resetting quotas, unlimited nodes, bidirectional or unidirectional accounting, and one-click web UI usage calibration.
  - **Two-Tier Telemetry History (`24h @ 2m` + `7d @ 30m P95`)**: Continuously records per-relay steady bandwidth, China 3-ISP return RTT & packet loss (CT / CU / CM), and real-time landing throughput, with automatic cold-start backfill from structured watchdog logs.
  - **6-Provider Notifier with Built-In SSRF Guard**: Supports WeCom, Telegram Bot, Bark, DingTalk, Feishu/Lark, and custom public HTTPS Webhooks with masked secrets and live test dispatch.
- **Built for AI Coding Agents & Long-Context Streams**:
  - Server-side local Unbound `serve-expired` 0ms optimistic DoT cache, BBR + FQ + thin-stream TCP tuning, AI API TLS 1.3 pre-warming, and pre-positioned **bulk binary, AI model-weight CDN, object-storage & downloader-process offload** (`cdn.hf.co`, `xethub.hf.co`, `r2.cloudflarestorage.com`, `s3.amazonaws.com`, `storage.googleapis.com`, `download.pytorch.org`, `aria2c`, `yt-dlp`, etc.) with `UDP:443 REJECT` rules before AI domain matching. `📺 视频与大流量分流` defaults to **`🧭 落地直连极速容灾` (Hy2 → Reality → CF Preferred)** instead of Cloudflare WS.
  - **Cloudflare Hub Unified Control Plane (`hub-cf/`)**: Manages multi-region VPS clusters via Workers + D1 + Durable Objects with aggregated traffic ledgers and strict region-isolated merged subscriptions.
  - **Cross-Platform Liquid Glass Desktop Client `Kuroshio-Desktop` (`client/desktop/`)**: Electron + React + built-in Mihomo + Rust `kuroshio-daemon` / `kuroshio-service`, integrating the `:7898` smart hedged proxy, `:7899` warm TLS AI acceleration pool, 4-state takeover modes, 3-state subscription isolation, and multi-cluster grouped ledgers (macOS arm64 & Windows x64).
- **Zero-Dependency Python 3.9+ CLI**: `deploy.py` uses strictly the Python standard library — shipping a pure-Python RFC 7748 X25519 Reality keypair generator and a stdlib TOML fallback parser.

---

## System Architecture

```mermaid
flowchart LR
    Client["Client<br/>Clash/Mihomo + Optional Smart Proxy Hedged Dialing"]
    subgraph Edge["Ingress & Intelligent Routing Layer"]
        RelayPool["0..N Tiered Relay Pool<br/>Realm Zero-Copy TCP + UDP DNAT / Hy2 Bridge<br/>Loopback Probe :9449"]
        CFEdge["Cloudflare 3-ISP Preferred Edge<br/>4 Slots (S1-S3 + Cross-/16 Backup S4)<br/>Authenticated Origin Pulls mTLS"]
    end
    subgraph Landing["Overseas Native Landing Node"]
        SB["sing-box<br/>Reality :443 / Hy2 Port-Hop / WS :10086"]
        Nginx["Nginx Loopback Gateway (:9443)<br/>Decoy Site · 3-ISP Subs · Console Proxy"]
        Unbound["Unbound 0ms Optimistic DoT Cache (:5353)"]
        Console["kuroshio-console (Pure Rust, ~1.4MB)<br/>1+N Ledger · 24h/7d Charts · Multi-Notify"]
        Daemons["Daemon Matrix: relay-watchdog · update-cf-sub<br/>anti-cn-guard · ai-egress-warmer"]
    end

    Client -->|"AI / Low-Latency Core Traffic"| RelayPool
    Client -->|"Video / Bulk / Failover"| CFEdge
    Client -->|"Direct Fallback"| SB
    RelayPool -->|"TCP / UDP Forward"| SB
    CFEdge -->|"mTLS WS"| Nginx
    Nginx --> SB
    Nginx --> Console
    SB --> Unbound
    Daemons --> Console
    Daemons -->|"Floating DNS / Health Probes"| RelayPool
```

---

## Repository Structure

```text
kuroshio/
├── deploy.py                    # Zero-dep cluster orchestrator CLI (init/detect/validate/render/apply/doctor/backup)
├── CHANGELOG.md                 # Bilingual release notes (auto-published to GitHub Releases)
├── cluster.example.toml         # Annotated reference configuration template
├── examples/
│   ├── single-node.toml         # Solo landing example (0 relays)
│   └── multi-relay-pool.toml    # 1 landing + 3 tiered relays example
├── kuroshio_lib/
│   ├── crypto.py                # Pure-Python RFC 7748 X25519 Reality keypair & secret generators
│   ├── geo.py                   # Zero-dep VPS country/region, flag emoji & Cloudflare colo auto-detector
│   ├── schema.py                # 12-section schema validation & default normalization
│   ├── toml_compat.py           # Python 3.9+ TOML parser fallback & commented serializer
│   └── renderer.py              # Landing / 0..N Relay / Console / Clash / Client artifact renderer
├── server/
│   ├── landing/                 # Landing daemons (watchdog/cf-sub/anti-cn/notify/geo/warmer)
│   └── relay/                   # Relay loopback probe & NIC counter agent (:9449)
├── console-rs/                  # Config-driven pure-Rust Ops Console + single-file index.html
├── hub-cf/                      # Cloudflare Workers + D1 + DO unified control plane & subscription merger
├── client/
│   └── desktop/                 # Cross-platform Electron desktop client (React + built-in Mihomo + Rust daemon/service)
├── scripts/
│   ├── build_musl.sh            # Portable static musl builder (macOS & Linux, x86_64 & aarch64)
│   ├── check_secrets.py         # Generic secret, PEM key & non-RFC5737 hardcoded IP scanner
│   ├── extract_release_notes.py # Bilingual Release Notes extractor from CHANGELOG.md
│   └── release_local.sh         # Local parallel 12-asset builder & GitHub Release uploader
└── tests/                       # Automated unittest suite
```

---

## Quick Start

### Option 1: One-Prompt AI Coding Agent Assisted Deployment (Recommended)

If you use **Antigravity**, Claude Code, Codex, or Cursor, copy and paste the prompt below to let your agent guide you interactively through `cluster.toml` generation, local audit, dry-run, and deployment:

> Clone `https://github.com/ZiPengWei/kuroshio`, inspect `README_EN.md` and `examples/`, ask me for my domain, landing VPS details, optional relay VPSs, and Cloudflare credentials, then run `./deploy.py init`, `validate`, `render`, and `apply --dry-run` for my review before applying and running `./deploy.py doctor`.

### Option 2: 3-Step CLI Deployment

#### Step 1: Clone & Generate `cluster.toml` with Fresh Offline Keys

```bash
git clone https://github.com/ZiPengWei/kuroshio.git
cd kuroshio

# Single-Node Solo Mode (1 overseas VPS, 0 relays)
./deploy.py init --domain example.com --relays 0

# Or: Tiered Relay Pool Mode (1 landing + 3 relays)
./deploy.py init --domain example.com --relays 3
```

`init` writes a `0600`-permissioned `cluster.toml` with freshly derived VLESS/WARP UUIDs, two RFC 7748 X25519 Reality keypairs, a Hysteria2 password, and internal probe/API tokens. See [examples/single-node.toml](./examples/single-node.toml) and [examples/multi-relay-pool.toml](./examples/multi-relay-pool.toml) for ready-to-read examples.

#### Step 2: Fill VPS Details, Prepare Console Binary & Render Locally

Edit `cluster.toml` with your VPS IPs, SSH key path, domain, and optional Cloudflare API Token, then validate and render all artifacts into `dist/rendered/`:

```bash
./deploy.py detect -c cluster.toml --write   # Optional: auto-detect VPS regions, flags & CF colo via SSH
./deploy.py validate -c cluster.toml
./deploy.py render -c cluster.toml
```

Obtain the static pure-Rust `kuroshio-console` binary (choose either option):

```bash
# Option A (Recommended): Download prebuilt static musl binary from GitHub Releases (x86_64 or aarch64)
curl -fL "https://github.com/ZiPengWei/kuroshio/releases/latest/download/kuroshio-console-linux-x86_64" \
  -o kuroshio-console-linux-x86_64 && chmod +x kuroshio-console-linux-x86_64

# Option B: Cross-compile locally with Rust (works on macOS & Linux, no Docker needed)
./scripts/build_musl.sh x86_64-unknown-linux-musl
# For ARM64 landing VPS: ./scripts/build_musl.sh aarch64-unknown-linux-musl
```

#### Step 3: Dry-Run, Apply Idempotently & Health-Check

```bash
# 1. Preview DNS records and node deployment plan
./deploy.py apply -c cluster.toml --dry-run

# 2. Deploy idempotently across DNS + Landing + 0..N Relays
./deploy.py apply -c cluster.toml

# 3. Run single-screen cluster-wide health check
./deploy.py doctor -c cluster.toml
```

---

## `cluster.toml` Configuration Reference

| Section | Required | Key Settings & Purpose |
|---|---|---|
| `[project]` | Yes | `brand_name`, `brand_emblem`, `sub_profile_name`, `region_badge`, `utc_offset_hours` |
| `[domains]` | Yes | `base_domain` plus subdomain prefixes (`landing_sub`, `edge_sub`, `ipv6_sub`, `relay_floating_sub`, etc.) |
| `[landing]` | Yes | Landing VPS SSH connection, `public_ipv4`/`public_ipv6`, `hy2_port_hop_range`, `quota_mode`/`quota_gb`, `enable_unbound_dot` |
| `[[relays]]` | Optional (`0..N`) | Per-relay `id`, `priority` (lower = higher priority), `network_mode` (`dual_stack_dnat` or `ipv4_nat_bridge`), `hy2_up_mbps`/`hy2_down_mbps` (dynamic Brutal cap rewriting), `ai_exclusive` (reserve backup relay for AI traffic only), `throttle_enter_mbps`/`throttle_exit_mbps`, `quota_mode` (`monthly`/`daily`/`unlimited`) & reset schedule |
| `[cloudflare]` | Optional | `auth_mode` (`token` recommended or `global_key`), `zone_id`, `enable_authenticated_origin_pulls` (mTLS), `target_colo`, 3-ISP seed IP lists |
| `[anti_cn]` | Optional | `enabled`, `bad_regions` (default `["CN","HK","MO"]`), `enable_warp_outbound`, `enable_google_gfe_sticky` |
| `[telemetry]` | Optional | `cn_isp_targets` (China Telecom / Unicom / Mobile return RTT probe targets) |
| `[notify]` | Optional | `provider` (`none`/`wecom`/`telegram`/`bark`/`dingtalk`/`feishu`/`webhook`) and credentials (also editable live in Ops Console) |
| `[routing]` | Optional | `direct_bypass_domains`, `landing_locked_domains`, `relay_locked_domains`, `media_apps_via_landing` (keeps video/IM off metered relays) |
| `[console]` | Optional | `base_path` (default `/console`), `loopback_port` (default `19443`), `https_port` (`9443` loopback Nginx) |
| `[client]` | Optional | `smart_proxy_port` (`7898`), `ai_accel_port` (`7899`), `hedged_escape_port` (`7895`), `hedge_delay_sec` (`1.35`), `route_aliases` (`anthropic`/`openai`), `upstream_ports` (fallback ports & template default `mixed-port`; clients auto-detect any non-`7897` Clash Verge Rev / Clash Party or system proxy port), `extra_no_proxy` |
| `[secrets]` | Auto-generated | Derived offline by `./deploy.py init` (UUIDs, X25519 Reality keys, Hy2 password, tokens). **Never commit to Git.** |

---

## Pure-Rust Ops Console

After deployment, visit `https://<edge_fqdn>/console/` (Cloudflare-accelerated) or `https://<landing_fqdn>/console/` (direct):

1. **First-Visit Security Initialization**: Prompts you to set an admin password hashed with **PBKDF2-HMAC-SHA256 (600,000 iterations)**, guarded by dual-track IP/global rate limiting, `HttpOnly; SameSite=Strict` cookies, Origin allowlisting, and CSRF tokens.
2. **Adaptive Solo / Multi-Relay Overview**: Automatically hides relay pool cards in `0`-relay mode and expands live `1..N` relay status + 3-ISP return RTT cards when relays are configured.
3. **Dynamic `1+N` Traffic Ledger**: Tracks every node's cycle usage, progress bar, and cumulative monthly total; click **Calibrate** on any node card to adjust quota modes or sync real ISP dashboard usage.
4. **Tiered Telemetry Charts**: Switch between `24h` (2-minute raw points) and `7d` (30-minute P95 rollup) across Relay Bandwidth, China 3-ISP Return RTT, and Landing Throughput.
5. **Multi-Channel Notifications & Redacted Logs**: Switch providers, send live test notifications, scan subscription QR codes, and inspect automatically redacted service logs.

---

## Cross-Platform All-in-One Desktop Client (`Kuroshio-Desktop`)

Download prebuilt installers from [GitHub Releases](https://github.com/ZiPengWei/kuroshio/releases):
- macOS 14+ (Apple Silicon): `Kuroshio-Desktop-macOS-arm64.dmg` (drag-and-drop) or `Kuroshio-Desktop-macOS-arm64.zip`
- Windows 10/11 (x64): `Kuroshio-Desktop-Windows-x64-setup.exe` (NSIS installer)

You can also build both platforms locally on macOS (outputs `.dmg`, `.zip`, `.exe` & `.sha256` to `dist/desktop/`):

```bash
bash client/desktop/scripts/fetch-sidecars.sh --target macos-arm64   # Fetch Mihomo sidecar & Geo assets once
bash client/desktop/scripts/build-desktop.sh --all                   # Build macOS & Windows installers + checksums
```

Key capabilities:
- **Built-in Mihomo & 4-State Takeover**: Supports orthogonal `off` / `system_proxy` / `mixed_tun` / `global_tun` takeover alongside `Rule` / `Global` / `Direct` routing, with install/uninstall support for the privileged `kuroshio-service` TUN helper.
- **Local Gateway & AI Acceleration**: Embedded Rust `kuroshio-daemon` provides the `:7898` smart hedged proxy (raw-byte framing + `1.35s` real TLS `ClientHello` parallel racing), `:7899` warm TLS AI connection pool, and periodic subscription auto-refresh.
- **3-State Subscription Isolation & Multi-Cluster Ledger**: Distinguishes Hub / single-cluster / external subscriptions (hiding Kuroshio-only UI on external profiles), pins the active zone in the grouped VPS traffic ledger, supports `expected=204` accurate delay probing, persists selected zones across restarts, and imports Clash Verge Rev / Clash Party / legacy configs losslessly.

---

## Zero-Plaintext Streaming Encrypted Backup

All node configs stream over SSH directly into `openssl enc -aes-256-cbc -pbkdf2 -iter 600000 -md sha256` with **zero plaintext ever written to local disk**:

```bash
# Encrypt and archive all nodes to backups/ (mode 0600)
./deploy.py backup -c cluster.toml

# Inspect encrypted archive file list
./deploy.py backup -c cluster.toml --list backups/landing-backup-latest.tar.gz.enc

# Decrypt into an isolated directory (mode 0700)
./deploy.py backup -c cluster.toml \
  --in-file backups/landing-backup-latest.tar.gz.enc \
  --decrypt-to ./restore-tmp
```

---

## Security Hygiene & Verification

- `.gitignore` excludes `cluster.toml`, `dist/`, `backups/`, `*.enc`, `*.key`, `*.pem`, and generated subscriptions by default.
- Relay loopback probes receive their shared secret via systemd `LoadCredential`, verify with constant-time comparison, and return `404` on any unauthorized request.
- Before opening a PR, run the full local verification suite:

```bash
python3 scripts/check_secrets.py
python3 -m unittest discover -s tests -v
cd console-rs && cargo test
```

## License

Released under the [MIT License](./LICENSE).
