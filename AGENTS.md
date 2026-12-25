# Kuroshio 项目工程与安全约束

本项目为跨平台代理集群声明式编排与客户端网关套件（Python `deploy.py`/`kuroshio_lib` + 服务端 Rust `console-rs` + macOS 原生 Rust `gateway-rs` / SwiftUI `swift-app`）。改动代码与交付时须遵守以下约定：

## 1. 交付边界与测试门禁
- 本仓为个人 GitHub 仓库（非 CNB 托管），**严禁擅自执行 `git push` 或创建 Git tag**；严禁改动无关部署集群或用户本机 Clash Verge 当前选中订阅。
- 每次改动后按影响范围跑通对应验证并确认零失败：
  - `console-rs`：`cd console-rs && cargo test`；若改动 `console-rs/index.html`，须用 `node -e` 校验所有内联 `<script>` 语法。
  - `gateway-rs`：`cd client/macos-app/gateway-rs && cargo test`。
  - Python 编排与服务端脚本：`python3 -m unittest discover -s tests -p 'test_*.py'`。
  - 敏感信息扫描（必跑）：`python3 scripts/check_secrets.py` 必须 `0 findings`；单测占位数据一律使用 `synthetic-*`、`/tmp/...`、`example.invalid` 等明确非敏感值。

## 2. 服务端 `console-rs` 安全红线
- **未登录接口最小暴露**：`GET /console/api/auth/status` 在 `authenticated: false` 时仅允许返回 `build_public_meta`（品牌、徽标、版本号），`username` 与 `csrf_token` 必须返回空字符串（绝不回退 `get_username()` 或调用 `build_meta` 泄露 `sub_token`/订阅 URL/内部域名）。
- **防缓存与鉴权**：鉴权、状态与机器摘要接口统一附带 `Cache-Control: no-store`；管理接口强制 `require_auth`（Origin + Session + 写操作 CSRF），机器接口统一复用常量时间 `verify_bearer_token`。
- **最小权限沙箱自更新**：`kuroshio-console.service` 始终维持 `ProtectSystem=strict` + `NoNewPrivileges=yes`，提权自更新仅通过 `kuroshio-self-update.path` / `.service` 触发，并在 `main()` `finally` 块无条件清理 trigger 文件防死循环。

## 3. 自更新与远端请求防护（`kuroshio-self-update.py` / `updater.rs` / `vps_traffic.rs`）
- **严格 URL 白名单**：使用 `urllib.parse.urlparse` / `url::Url::parse` 校验主机、默认 443 端口、禁止 userinfo（防 `127.0.0.1@evil.com` 绕过）与控制字符/换行；生产态严禁放行 HTTP 或回环地址（健康检查白名单须独立拆分）；外部请求通过 `curl --proto =https -K -` 经 stdin 传参，绝不将 Bearer Token 暴露在命令行参数中，并校验逐跳重定向目标防 HTTPS 降级。
- **防路径穿越与脱敏**：tar 解压必须先规范化并按 `PurePosixPath` 逐段拒绝 `..`/绝对路径/软硬链接/特殊设备（严禁仅用 `lstrip("./")` 导致 `./../` 绕过）；写入状态文件（如 `update-status.json`）或报错前必须经 `_redact_text()` 脱敏。
- **部署归档规范**：`deploy.py` 流式 tar 打包须显式写入真实 `ti.mtime` 并使用 `tar --no-same-owner`；`/etc/sing-box/config.json` 保持 `root:sing-box 0640`。

## 4. macOS App 多集群隔离与重装规范
- **多集群自动跟随与防竞态**：`~/.config/kuroshio-client/config.json` 支持 `clusters[]` 跟随 Clash Verge 活跃配置；命中外部订阅时必须零优选同步、零 AI 上报、零 VPS 账本请求；异步任务（`isp-state.json`、`ai_learner`、`vps_traffic`）回写缓存或状态前须二次校验 `cluster_id` / `profile_uid`（或代际编号）防止切集群串数据。
- **Rust / Swift 契约兼容**：`gateway-rs` `/overview` 与 `swift-app/Sources/Models.swift` 新增字段均使用 `decodeIfPresent` 保持向后兼容，保留既有 `GatewayFormatters.bytes(_ count: Int)` 重载；修改后建议用 `xcrun swiftc` 针对真实 `/overview` JSON 做一次 `JSONDecoder` 实测。
- **防自断代理重装**：编译期间保持旧版 `/Applications/Kuroshio Gateway.app` 运行（先执行 `bash client/macos-app/build-app.sh --no-install`），再于单条短 shell 命令中原子完成退出旧 App → `ditto` 覆盖安装 → `codesign --verify --deep --strict` → `open -g -a` 拉起并等待 `:7898` 恢复。
- **服务端跨架构构建**：修改 `console-rs` 后使用 `bash scripts/build_musl.sh x86_64-unknown-linux-musl` 编译静态 musl 二进制，再经 `deploy.py apply --only landing` 部署并执行 `deploy.py backup` 刷新 `0600` 加密灾备。

## 5. AI 路由防误劫持、预热与可观测性
- **基础设施域 vs 同主域独立 AI 子域**：`console-rs`（`validate_target_domain`）与 `gateway-rs`（`ai_learner`）禁止按整棵 `base_domain` 后缀一刀切拦截——仅拒绝裸 `base_domain` 及明确基础设施主机（`edge`/`landing`/`ipv6`/`relay` 及其子域），放行同主域下独立托管的 AI 子域名。
- **本地 AI 种子与元数据闭环**：`ai_learner` 扫描本地 AI 客户端配置时须同时支持直连 URL 与本地加速网关格式（`http://127.0.0.1:<port>/https/<host>`）；上报 `POST /console/api/ai-routes/report` 时必须完整携带 `process`、`evidence`、`winner_reason` 与 `bench` 字段对齐 `AiRouteReportReq`。
- **`learned-bulk` 防误劫持自愈**：`load_learned_bulk` 启动加载与 `render_learned_bulk_yaml` 渲染时**必须**传入真实 `base_domains` 并过滤 `known_domains_snapshot()`、主流 AI 域及 `challenges.cloudflare.com`（严禁传 `&[]`），有剔除时立即回写 `learned-bulk.json`，防止大流量学习把 AI 接口或 CF 验证码拖进 `CF优选 WS` 形成双重 CF。
- **GFE 粘性锁、Unbound TTL 与精准日志去噪**：`anti-cn-guard.py` `_refresh_sticky_hosts` 须合并默认粘性域（含 `aicode.googleapis.com` 共 7 域）与既有 `predef` 键确保新增默认域自动回填；`Unbound` `cache-min-ttl` 设为略大于 `ai-egress-warmer` 周期（`180s > 150s`）；`sing-box.service.d/oom.conf` 仅精准过滤预期噪音，**严禁宽泛过滤 `i/o timeout` 或 `connection reset by peer`** 以免掩盖上游 AI 出站故障，并注意清理旧 `override.conf`；`smart_proxy` 失败计数须配套脱敏限频摘要日志（仅记录 `stage` 与纯 `host`）。
