# Kuroshio 项目工程与安全约束

本项目为跨平台代理集群声明式编排与客户端网关套件（Python `deploy.py`/`kuroshio_lib` + 服务端 Rust `console-rs` + Cloudflare 总控台 `hub-cf` + 桌面客户端 Electron/React/Rust `client/desktop` + macOS 原生 `gateway-rs` / SwiftUI `swift-app`）。改动代码与交付时须遵守以下约定：

## 1. 交付边界与测试门禁
- 本仓为个人 GitHub 仓库（非 CNB 托管），**严禁擅自执行 `git push` 或创建 Git tag**；严禁改动无关部署集群或用户本机 Clash Verge 当前选中订阅。
- 每次改动后按影响范围跑通对应验证并确认零失败：
  - `console-rs`：`cd console-rs && cargo test`；若改动 `console-rs/index.html`，须用 `node -e` 校验所有内联 `<script>` 语法。
  - `gateway-rs`：`cd client/macos-app/gateway-rs && cargo test`。
  - `hub-cf`：`cd hub-cf && npm run typecheck && npm test`（覆盖单内联 `<script>` 语法、区域隔离与账本校准 RPC 契约）。
  - `client/desktop`：`cd client/desktop && node --test tests/trayMenu.test.cjs && node --check electron/main.cjs && node --check electron/trayMenu.cjs && node --check electron/preload.cjs && pnpm exec tsc --noEmit && pnpm run build && (cd rust && cargo test --workspace)`。
  - Python 编排与服务端脚本：`python3 -m unittest discover -s tests -p 'test_*.py'`。
  - 敏感信息扫描（必跑）：`python3 scripts/check_secrets.py` 必须 `0 findings`；单测占位数据一律使用 `synthetic-*`、`/tmp/...`、`example.invalid` 等明确非敏感值。
- **本地全量构建并上传 GitHub Release（默认发版路径，禁用慢速云端打包，仅发布 `Kuroshio-Desktop` 双端与服务端）**：仅在用户明确要求发版/发布时执行。因 GitHub Actions macOS/musl 发版流水线排队与构包过慢，`.github/workflows/ci-release.yml` 已关闭 `v*` 标签及日常 `push`/`pull_request` 的自动云端打包（仅保留手动 `workflow_dispatch` 应急入口），后续发版**不再构建或上传旧版 `Kuroshio-Gateway`**，一律在本机完成全部 **12 份资产**构建与校验，再通过 `gh release create` / `upload` 直接上传至 GitHub Release（推荐直接运行 `bash scripts/release_local.sh v<ver>`，支持 `--build-only` 干跑）：
  1. 统一递增版本号并补齐双语 `CHANGELOG.md`（`kuroshio_lib/__init__.py`、`console-rs/Cargo.{toml,lock}`、`console-rs/index.html`、`client/desktop/package.json`、`client/desktop/rust/crates/{kuroshio-core,kuroshio-daemon,kuroshio-service}/Cargo.toml`、`client/desktop/rust/Cargo.lock`、`tests/test_kuroshio.py` 双语提取断言），跑通全量 Python/Rust/`hub-cf`/`client/desktop` 单测、JS 语法校验与 `scripts/check_secrets.py`（`0 findings`）。
  2. 在本机并行构建全套 12 份发布资产与 `.sha256`：
     - `Kuroshio-Desktop` 双端：`bash client/desktop/scripts/build-desktop.sh --all`（产出 `Kuroshio-Desktop-macOS-arm64.{dmg,zip}`、`Kuroshio-Desktop-Windows-x64-setup.exe` 及 `.sha256`，并对 macOS App 执行 `codesign --verify --deep --strict`）；
     - Linux 静态 musl 二进制：使用本机 `rust-lld` 分别执行 `bash scripts/build_musl.sh x86_64-unknown-linux-musl` 与 `bash scripts/build_musl.sh aarch64-unknown-linux-musl`，拷贝为 `kuroshio-console-linux-{x86_64,aarch64}` 并生成 `.sha256`；
     - 服务端升级包：打包 `VERSION`、`server/{landing,relay}`、`console-rs/index.html`、`kuroshio_lib`（剔除 `__pycache__`/`*.pyc`/`.DS_Store`）为 `kuroshio-server-bundle.tar.gz` 及 `.sha256`。
  3. 提交并打附注 tag `v<ver>`，执行 `git push origin main v<ver>` 后，用 `python3 scripts/extract_release_notes.py v<ver>` 生成双语 Release Notes，调用 `gh release create v<ver> <全部资产与.sha256> --title "Kuroshio v<ver>" --notes-file <notes>` 直接发布（若 Release 已存在则覆盖上传并同步正文、清理过期资产），最后用 `gh release view v<ver>` 核验全部 12 份资产完整上架。

## 2. 服务端 `console-rs` 安全红线
- **未登录接口最小暴露**：`GET /console/api/auth/status` 在 `authenticated: false` 时仅允许返回 `build_public_meta`（品牌、徽标、版本号），`username` 与 `csrf_token` 必须返回空字符串（绝不回退 `get_username()` 或调用 `build_meta` 泄露 `sub_token`/订阅 URL/内部域名）。
- **防缓存与鉴权**：鉴权、状态与机器摘要接口统一附带 `Cache-Control: no-store`；管理接口强制 `require_auth`（Origin + Session + 写操作 CSRF），机器接口统一复用常量时间 `verify_bearer_token`。
- **最小权限沙箱自更新**：`kuroshio-console.service` 始终维持 `ProtectSystem=strict` + `NoNewPrivileges=yes`，提权自更新仅通过 `kuroshio-self-update.path` / `.service` 触发，并在 `main()` `finally` 块无条件清理 trigger 文件防死循环。

## 3. 自更新与远端请求防护（`kuroshio-self-update.py` / `updater.rs` / `vps_traffic.rs`）
- **严格 URL 白名单**：使用 `urllib.parse.urlparse` / `url::Url::parse` 校验主机、默认 443 端口、禁止 userinfo（防 `127.0.0.1@evil.com` 绕过）与控制字符/换行；生产态严禁放行 HTTP 或回环地址（健康检查白名单须独立拆分）；外部请求通过 `curl --proto =https -K -` 经 stdin 传参，绝不将 Bearer Token 暴露在命令行参数中，并校验逐跳重定向目标防 HTTPS 降级。
- **防路径穿越与脱敏**：tar 解压必须先规范化并按 `PurePosixPath` 逐段拒绝 `..`/绝对路径/软硬链接/特殊设备（严禁仅用 `lstrip("./")` 导致 `./../` 绕过）；写入状态文件（如 `update-status.json`）或报错前必须经 `_redact_text()` 脱敏。
- **部署归档规范**：`deploy.py` 流式 tar 打包须显式写入真实 `ti.mtime` 并使用 `tar --no-same-owner`；`/etc/sing-box/config.json` 保持 `root:sing-box 0640`。
- **部署断线防呆与原子权限门禁**：`_push_tar_bundle` 须在解压同一条远端命令内原子恢复 `/etc/sing-box/config.json` 为 `root:sing-box 0640`（防后续步骤断线残留 `0600`）；`_push_binary_atomic` 上传前先校验远端 SHA-256，一致则跳过避免重复跨海传大文件；重启 `sing-box` / `kuroshio-singbox` 前强制 `su -s /bin/sh sing-box -c 'test -r /etc/sing-box/config.json'`，重启后强制 `sleep 1 && systemctl is-active --quiet`（绝不将 `activating` 视作成功）；`_ssh_base_args` 支持 `KUROSHIO_SSH_BIND_ADDR` 绑定物理出口 IP 绕过应急 TUN。

## 4. macOS App 多集群隔离与重装规范
- **多集群自动跟随与防竞态**：`~/.config/kuroshio-client/config.json` 支持 `clusters[]` 跟随 Clash Verge 活跃配置；命中外部订阅时必须零优选同步、零 AI 上报、零 VPS 账本请求；异步任务（`isp-state.json`、`ai_learner`、`vps_traffic`）回写缓存或状态前须二次校验 `cluster_id` / `profile_uid`（或代际编号）防止切集群串数据。
- **Rust / Swift 契约兼容**：`gateway-rs` `/overview` 与 `swift-app/Sources/Models.swift` 新增字段均使用 `decodeIfPresent` 保持向后兼容，保留既有 `GatewayFormatters.bytes(_ count: Int)` 重载；修改后建议用 `xcrun swiftc` 针对真实 `/overview` JSON 做一次 `JSONDecoder` 实测。
- **防自断代理重装**：编译期间保持旧版 `/Applications/Kuroshio Gateway.app` 运行（先执行 `bash client/macos-app/build-app.sh --no-install`），再于单条短 shell 命令中原子完成退出旧 App → `ditto` 覆盖安装 → `codesign --verify --deep --strict` → `open -g -a` 拉起并等待 `:7898` 恢复。
- **服务端跨架构构建**：修改 `console-rs` 后使用 `bash scripts/build_musl.sh x86_64-unknown-linux-musl` 编译静态 musl 二进制，再经 `deploy.py apply --only landing` 部署并执行 `deploy.py backup` 刷新 `0600` 加密灾备。
- **TUN 防回环与物理网卡直连探测**：Cloudflare 代理域 `edge.<base_domain>` 须保留在 `dns.fake-ip-filter`（确保直连解析真实 IP），但**严禁写入 `sniffer.skip-domain`**（仅直连节点服务器域如 `landing`/`ipv6`/`hk*` 写入 `skip-domain`），否则 TUN 下普通进程因跳过 SNI 嗅探会绕落地机回环并导致 ISP 识别退化为 `default`。`gateway-rs` 调用外部 `/usr/bin/curl` 执行的直连订阅与遥测请求（`curl_direct_http`）**必须**绑定物理出口网卡（`-K -` 写入 `interface = "<iface>"`，过滤 `utun*`/`lo*`/`bridge*` 与非法字符，绑定异常时自动回退）；首次 `isp_hint == "default"` 时须先拉订阅识真 ISP 再上报 CF 遥测，避免污染 `default` 桶。

## 5. AI 路由防误劫持、预热与可观测性
- **基础设施域 vs 同主域独立 AI 子域**：`console-rs`（`validate_target_domain`）与 `gateway-rs`（`ai_learner`）禁止按整棵 `base_domain` 后缀一刀切拦截——仅拒绝裸 `base_domain` 及明确基础设施主机（`edge`/`landing`/`ipv6`/`relay` 及其子域），放行同主域下独立托管的 AI 子域名。
- **本地 AI 种子与元数据闭环**：`ai_learner` 扫描本地 AI 客户端配置时须同时支持直连 URL 与本地加速网关格式（`http://127.0.0.1:<port>/https/<host>`）；上报 `POST /console/api/ai-routes/report` 时必须完整携带 `process`、`evidence`、`winner_reason` 与 `bench` 字段对齐 `AiRouteReportReq`。
- **`learned-bulk` 防误劫持自愈**：`load_learned_bulk` 启动加载与 `render_learned_bulk_yaml` 渲染时**必须**传入真实 `base_domains` 并过滤 `known_domains_snapshot()`、主流 AI 域及 `challenges.cloudflare.com`（严禁传 `&[]`），有剔除时立即回写 `learned-bulk.json`，防止大流量学习把 AI 接口或 CF 验证码拖进 `CF优选 WS` 形成双重 CF。
- **GFE 粘性锁、Unbound TTL 与精准日志去噪**：`anti-cn-guard.py` `_refresh_sticky_hosts` 须合并默认粘性域（含 `aicode.googleapis.com` 共 7 域）与既有 `predef` 键确保新增默认域自动回填；`Unbound` `cache-min-ttl` 设为略大于 `ai-egress-warmer` 周期（`180s > 150s`）；`sing-box.service.d/oom.conf` 仅精准过滤预期噪音，**严禁宽泛过滤 `i/o timeout` 或 `connection reset by peer`** 以免掩盖上游 AI 出站故障，并注意清理旧 `override.conf`；`smart_proxy` 失败计数须配套脱敏限频摘要日志（仅记录 `stage` 与纯 `host`）。
- **AI 容灾组纯净化、预热活跃排序与防误学**：所有 AI 容灾组（含 `🛡️ AI 中转直出容灾`）**100% 禁用 CF WS**；`🧭 落地直连极速容灾` 维持纯叶子 `type: fallback`（`CF优选 → Reality → Hysteria2`）。`ai-egress-warmer.py` 必须保留全部 `CORE_AI_HOSTS`、跳过 `route == "direct"` 域、按 `updated_at` 倒序保留活跃 AI 域（上限 `>= 64`，严禁字母表硬截断 `[:32]`）并对非核心死域连续失败做冷却退避。`ai_learner` 自动跳过 `extra_no_proxy` 匹配域及国内常见娱乐/音乐域名（切勿误屏蔽可能托管 AI API 的 `aliyuncs.com`/`volces.com`）。
- **落地/中转内核与守护契约**：`table inet` 下 `nftables` `chain mss_clamp` 须显式写 `meta nfproto ipv4` / `meta nfproto ipv6`（禁止 `ip protocol tcp` / `ip6 nexthdr tcp` 防协议族被剥离导致 IPv4 `:443` 误压为 `1340`）；落地机 `fail2ban` 通过 `etc/fail2ban/jail.d/99-kuroshio-sshd.conf` 显式匹配 `_SYSTEMD_UNIT=ssh.service + _COMM=sshd + _COMM=sshd-session`；中转 `kuroshio-singbox.service` 配 `LogFilterPatterns` 并由 `deploy.py` 按远端 `systemd >= 253` 自动兼容；清理 `/etc/sysctl.d/` 下字母序靠后的旧 `99-proxy-turbo.conf` / `99-sec-hardening.conf` 防反盖 `99-kuroshio-*.conf`。
- **跨海纯 IPv4 桥接与防 MSS 塌缩契约**：`ipv4_nat_bridge` 的 `landing-reality-out` 禁用 `h2mux`、改用独立 `flow: "xtls-rprx-vision"`（防高重传乱序下 H2-over-H2 队头阻塞与僵尸连接）；已由 `nftables` 对称钳制 MSS（`1360/1340`）的落地与中转统一设 `net.ipv4.tcp_mtu_probing = 0`（防误压至 `mss: 337`）与 `net.ipv4.tcp_reordering = 40`，中转通过 `etc/sysctl.d/99-zz-kuroshio-relay.conf` 覆盖旧 `99-proxy-turbo.conf`；纯 IPv4 中转下发 `systemd-networkd-wait-online.service.d/99-kuroshio-ipv4.conf`（`--any --operational-state=routable`）而不碰 `/etc/netplan`；精准过滤预期 `stream error: stream ID [0-9]+; NO_ERROR`（仍严禁过滤 `i/o timeout`、`connection reset by peer` 或 `tls:`）。

## 6. Cloudflare Hub（`hub-cf/`）架构与部署契约
- **单脚本断言与构建安全**：`hub-cf/public/index.html` 必须保持唯一内联 `<script>` 标签并通过 `hub-cf/test/hub.test.ts` 的 `new Function` 语法校验；`wrangler.local.jsonc` 与 `.dev.vars` 必须保持 gitignored，仓库内 `wrangler.jsonc` 仅允许占位 D1 ID，严禁写入真实域名/账号 ID/密钥。
- **严格区域隔离与账本校准**：订阅渲染须强制 JP/HK/US 区域严格隔离（日本专区视频零中转，香港专区保留 AI 链路不断连）；流量校准接口经 `calibrate_used_gb` 走鉴权 + Durable Object RPC 转发至集群 `hub_agent.rs`。
- **活跃中转字段兼容**：`hub-cf/src/sub_renderer.ts` 解析活跃中转时须同时兼容 `relay_state.active_relay` 与 `active_relay_id`（优先读取 `active_relay`），避免活跃中转切换后仍误回退首节点 Brutal 速率。
- **前端异步竞态与可视化细节**：集群详情切换时通过 `lastLoadedDetailCluster` 立即清空旧集群日志与历史数据防串台；通知配置页通过 `ntUserPicked` 标记避免迟到的 `loadNotify()` 覆盖用户快速切换的卡片；粘性底部操作栏背景使用高不透明 `color-mix(in srgb, var(--surface-solid) 92%, transparent)` 防透底；宽幅 SVG 图表使用 `getScreenCTM().inverse()` 做悬停坐标映射、首尾 X 轴刻度用 `start`/`end` 锚点并为参考线标签加 `paint-order="stroke"` 描边防遮挡。
- **本机部署入口**：本地 `hub-cf/node_modules/.bin/wrangler` 若缺失 arm64 `workerd`，统一使用全局 `wrangler deploy --config wrangler.local.jsonc` 部署，且变更前端后须在 `ego-browser` 禁缓存刷新验证线上版本。

## 7. Electron 桌面客户端（`client/desktop/`）工程约束
- **三态订阅识别与外部隔离**：按订阅 YAML 内容准确区分黑潮 Hub / 单集群 / 外部订阅；命中外部订阅时必须隐藏专区切换、AI 热池、CF 优选、VPS 账本及 Hub 控制台入口。
- **四态接管模式与并发锁边界**：接管模式 `off` / `system_proxy` / `mixed_tun` / `global_tun` 与分流模式 `Rule` / `Global` / `Direct` 正交；`mixed_tun` 强制 `system_proxy=true, tun_enabled=true, tun_mode="mixed", strict-route: false`，`global_tun` 强制 `system_proxy=false, tun_enabled=true, tun_mode="global", strict-route: true`。`kuroshio-core` 中 `set_takeover_mode` 等异步切换函数不得让 `RwLockWriteGuard` 生命周期跨越 `.await`（如失败回滚 `sys_proxy::set_system_proxy`），须先在同步块返回结果并释放锁。
- **分组还原与嵌套组过滤**：`buildSortedProxyGroups`（`src/lib/proxyGroups.ts` 与 `electron/trayMenu.cjs`）须依据 `GLOBAL.all` 还原 YAML 声明顺序（规避 `serde_json::Map` Unicode 重排），拆分一级主组/子组/隐藏容灾组；`ProxiesPage.tsx` 测速与列表渲染须通过 `isGroupLike` 跳过嵌套策略组，超时节点置底并支持搜索。
- **桌面交互与托盘菜单契约**：已安装特权服务时仅展示「卸载特权服务」（与安装按钮互斥）；关闭主窗口后隐藏 Dock / 任务栏图标（macOS 与 Windows 一致）；`electron/trayMenu.cjs` 维持 15s 轮询与菜单指纹去重，Windows 平台菜单文本须将 `&` 转义为 `&&`。
- **打包与测试目录规范**：修改 `kuroshio-core` 或 `kuroshio-daemon` 后必须先重新编译并拷贝至 `client/desktop/rust/binaries/kuroshio-daemon-aarch64-apple-darwin` 再执行 `electron-builder`；打包脚本一律开启 `set -euo pipefail`，严禁用 `|| true` 吞掉失败码；桌面单测统一置于 `client/desktop/tests/`，不得打入 `app.asar`。
- **本地 `:7898` 网关、自动刷新与重装防断线红线**：`gateway_engine.rs` 严禁使用 `BufReader::into_inner()` 丢弃预读字节（须原始字节读取并完整透传 `leftover`，防 `tls: bad record MAC`）；`CONNECT` 立即回 `200` 并对 AI 域 `1.35s` 真 `ClientHello`（`0x16 0x03`）远端首字节做并发竞速，双向转发保持 `128 KB` 缓冲；`kuroshio-daemon` 后台按 `update_interval_hours` 定时触发 `refresh_active_profile_if_due`；调用 `engine.start(...)` 等写锁方法时避免将 `parking_lot::RwLockReadGuard` 临时值跨 `.await` 传入造成自死锁。**防叠加断线红线**：远端 VPS 全部确认 `active`（非 `activating`）且 `:443` 正常监听前，严禁重装本地 `Kuroshio.app`；用户已切换应急订阅时，严禁重启本地 App 或强行切回订阅。
