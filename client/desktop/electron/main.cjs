const {
  app,
  BrowserWindow,
  Menu,
  Notification,
  Tray,
  clipboard,
  ipcMain,
  nativeImage,
  shell,
} = require("electron");
const { spawn } = require("node:child_process");
const crypto = require("node:crypto");
const fs = require("node:fs");
const http = require("node:http");
const path = require("node:path");
const readline = require("node:readline");
const {
  buildTerminalProxyCommand,
  buildTrayMenuTemplate,
  buildTrayTooltip,
  computeMenuFingerprint,
} = require("./trayMenu.cjs");

let mainWindow = null;
let tray = null;
let daemonProc = null;
let daemonPort = 0;
let daemonToken = "";
let isQuitting = false;
let pendingNavPage = null;
let trayPollTimer = null;
let syncInFlight = null;
let lastMenuFingerprint = "";

const trayState = {
  platform: process.platform,
  config: {
    system_proxy: false,
    tun_enabled: false,
    tun_mode: "mixed",
    proxy_mode: "rule",
    active_profile_id: null,
    ports: { mixed_port: 7897 },
    profiles: [],
  },
  subscription: {
    profile_id: null,
    profile_name: "",
    subscription_kind: "external",
    is_kuroshio: false,
    is_hub: false,
    hub_zones: [],
  },
  snapshot: null,
  proxies: null,
  serviceStatus: null,
};

const gotLock = app.requestSingleInstanceLock();
if (!gotLock) {
  app.quit();
  process.exit(0);
}

app.setAsDefaultProtocolClient("clash");
app.setAsDefaultProtocolClient("kuroshio");

app.on("second-instance", () => {
  showMainWindow();
});

function resolveSidecarPaths() {
  const isWin = process.platform === "win32";
  if (app.isPackaged) {
    const binDir = path.join(process.resourcesPath, "bin");
    const resDir = path.join(process.resourcesPath, "resources");
    return {
      daemonBin: path.join(binDir, isWin ? "kuroshio-daemon.exe" : "kuroshio-daemon"),
      mihomoBin: path.join(binDir, isWin ? "mihomo.exe" : "mihomo"),
      serviceBin: path.join(binDir, isWin ? "kuroshio-service.exe" : "kuroshio-service"),
      resDir,
      trayIcon: path.join(process.resourcesPath, "tray.png"),
    };
  }
  const binDir = path.join(__dirname, "..", "rust", "binaries");
  const resDir = path.join(__dirname, "..", "rust", "resources");
  let triple = "aarch64-apple-darwin";
  if (isWin) {
    triple = "x86_64-pc-windows-msvc.exe";
  } else if (process.arch === "x64") {
    triple = "x86_64-apple-darwin";
  }
  return {
    daemonBin: path.join(binDir, `kuroshio-daemon-${triple}`),
    mihomoBin: path.join(binDir, `mihomo-${triple}`),
    serviceBin: path.join(binDir, `kuroshio-service-${triple}`),
    resDir,
    trayIcon: path.join(__dirname, "..", "build", "tray.png"),
  };
}

function getConfigDir() {
  return path.join(app.getPath("appData"), "io.kuroshio.desktop");
}

function notifyUser(title, body) {
  try {
    if (Notification && typeof Notification.isSupported === "function" && Notification.isSupported()) {
      new Notification({ title: String(title || "Kuroshio"), body: String(body || "") }).show();
    }
  } catch {
    // 忽略系统通知权限或环境异常
  }
}

function pushTrayEvent(payload) {
  if (payload?.type === "navigate" && payload.page) {
    if (!mainWindow || mainWindow.isDestroyed() || mainWindow.webContents.isLoading()) {
      pendingNavPage = String(payload.page);
      return;
    }
    pendingNavPage = null;
    mainWindow.webContents.send("kuroshio:tray-event", payload);
    return;
  }
  if (mainWindow && !mainWindow.isDestroyed() && !mainWindow.webContents.isLoading()) {
    mainWindow.webContents.send("kuroshio:tray-event", payload);
  }
}

function updateSubscriptionState(next) {
  if (!next || typeof next !== "object") return false;
  const normalized = {
    profile_id: next.profile_id ?? null,
    profile_name: String(next.profile_name || ""),
    subscription_kind: String(next.subscription_kind || "external"),
    is_kuroshio: Boolean(next.is_kuroshio),
    is_hub: Boolean(next.is_hub),
    hub_zones: Array.isArray(next.hub_zones) ? next.hub_zones.filter((z) => typeof z === "string") : [],
  };
  const changed = JSON.stringify(normalized) !== JSON.stringify(trayState.subscription);
  trayState.subscription = normalized;
  return changed;
}

const SYNC_AFTER_RPCS = new Set([
  "activate_profile",
  "delete_profile",
  "refresh_profile",
  "import_profile_url",
  "import_hub_config_json",
  "select_proxy",
  "switch_hub_zone",
  "set_proxy_mode",
  "set_takeover_mode",
  "set_tun_enabled",
  "test_group_delay",
  "test_single_proxy_delay",
  "restart_mihomo",
  "install_privileged_service",
  "uninstall_privileged_service",
  "run_migration",
]);

function rawDaemonCall(cmd, args = {}) {
  return new Promise((resolve, reject) => {
    if (!daemonPort || !daemonToken) {
      reject(new Error("本地守护引擎尚未就绪"));
      return;
    }
    const payload = Buffer.from(JSON.stringify({ cmd, args }), "utf8");
    const req = http.request(
      {
        hostname: "127.0.0.1",
        port: daemonPort,
        path: "/rpc",
        method: "POST",
        agent: false,
        headers: {
          "Content-Type": "application/json",
          "Content-Length": payload.length,
          Authorization: `Bearer ${daemonToken}`,
        },
        timeout: 65000,
      },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          try {
            const raw = Buffer.concat(chunks).toString("utf8");
            const parsed = JSON.parse(raw);
            if (parsed.ok) resolve(parsed.data);
            else reject(new Error(parsed.error || "守护引擎返回错误"));
          } catch (err) {
            reject(err);
          }
        });
      },
    );
    req.on("error", reject);
    req.on("timeout", () => req.destroy(new Error(`RPC 超时: ${cmd}`)));
    req.write(payload);
    req.end();
  });
}

function callDaemon(cmd, args = {}) {
  return rawDaemonCall(cmd, args).then((data) => {
    let shouldRefresh = false;
    if (cmd === "get_bootstrap_state") {
      if (data?.config) {
        trayState.config = data.config;
        shouldRefresh = true;
      }
      if (data?.subscription) {
        updateSubscriptionState(data.subscription);
        shouldRefresh = true;
      }
    } else if (cmd === "get_dashboard_snapshot" && data) {
      trayState.snapshot = data;
      if (data.proxy_mode) trayState.config.proxy_mode = data.proxy_mode;
      if (typeof data.system_proxy === "boolean") trayState.config.system_proxy = data.system_proxy;
      if (typeof data.tun_enabled === "boolean") trayState.config.tun_enabled = data.tun_enabled;
      if (data.tun_mode) trayState.config.tun_mode = data.tun_mode;
      if (data.subscription) updateSubscriptionState(data.subscription);
      shouldRefresh = true;
    } else if (cmd === "get_proxies" && data) {
      trayState.proxies = data;
      shouldRefresh = true;
    } else if (cmd === "get_service_status" && data) {
      trayState.serviceStatus = data;
      shouldRefresh = true;
    } else if ((cmd === "activate_profile" || cmd === "delete_profile") && data?.subscription_kind) {
      shouldRefresh = updateSubscriptionState(data);
    } else if (cmd === "set_system_proxy") {
      trayState.config = { ...trayState.config, system_proxy: Boolean(args.enable) };
      shouldRefresh = true;
    } else if (cmd === "set_takeover_mode" && args.mode) {
      const m = String(args.mode);
      if (m === "off") {
        trayState.config = { ...trayState.config, system_proxy: false, tun_enabled: false, tun_mode: "mixed" };
      } else if (m === "system_proxy") {
        trayState.config = { ...trayState.config, system_proxy: true, tun_enabled: false, tun_mode: "mixed" };
      } else if (m === "mixed_tun") {
        trayState.config = { ...trayState.config, system_proxy: true, tun_enabled: true, tun_mode: "mixed" };
      } else if (m === "global_tun") {
        trayState.config = { ...trayState.config, system_proxy: false, tun_enabled: true, tun_mode: "global" };
      }
      if (trayState.snapshot) {
        trayState.snapshot.takeover_mode = m;
        trayState.snapshot.system_proxy = trayState.config.system_proxy;
        trayState.snapshot.tun_enabled = trayState.config.tun_enabled;
        trayState.snapshot.tun_mode = trayState.config.tun_mode;
      }
      shouldRefresh = true;
    } else if (cmd === "set_tun_enabled") {
      trayState.config = { ...trayState.config, tun_enabled: Boolean(args.enable) };
      shouldRefresh = true;
    } else if (cmd === "set_proxy_mode" && args.mode) {
      trayState.config = { ...trayState.config, proxy_mode: String(args.mode) };
      if (trayState.snapshot) trayState.snapshot.proxy_mode = String(args.mode);
      shouldRefresh = true;
    }
    if (shouldRefresh) refreshTrayMenu();

    if (SYNC_AFTER_RPCS.has(cmd)) {
      const includeService =
        cmd === "install_privileged_service" ||
        cmd === "uninstall_privileged_service" ||
        cmd === "set_takeover_mode" ||
        cmd === "set_tun_enabled";
      syncTrayState({ includeProxies: true, includeService, includeBootstrap: true }).catch(() => {});
    }
    return data;
  });
}

async function syncTrayState({
  includeProxies = false,
  includeService = false,
  includeBootstrap = false,
} = {}) {
  if (!daemonPort || !daemonToken) return;
  if (syncInFlight) return syncInFlight;
  syncInFlight = (async () => {
    const tasks = [
      rawDaemonCall("get_dashboard_snapshot")
        .then((snap) => {
          if (snap) {
            trayState.snapshot = snap;
            if (snap.proxy_mode) trayState.config.proxy_mode = snap.proxy_mode;
            if (snap.subscription) updateSubscriptionState(snap.subscription);
          }
        })
        .catch(() => {}),
    ];
    if (includeBootstrap) {
      tasks.push(
        rawDaemonCall("get_bootstrap_state")
          .then((boot) => {
            if (boot?.config) trayState.config = boot.config;
            if (boot?.subscription) updateSubscriptionState(boot.subscription);
          })
          .catch(() => {}),
      );
    }
    if (includeProxies) {
      tasks.push(
        rawDaemonCall("get_proxies")
          .then((p) => {
            if (p) trayState.proxies = p;
          })
          .catch(() => {}),
      );
    }
    if (includeService) {
      tasks.push(
        rawDaemonCall("get_service_status")
          .then((s) => {
            if (s) trayState.serviceStatus = s;
          })
          .catch(() => {}),
      );
    }
    await Promise.all(tasks);
    refreshTrayMenu();
  })().finally(() => {
    syncInFlight = null;
  });
  return syncInFlight;
}

function startTrayPolling() {
  stopTrayPolling();
  trayPollTimer = setInterval(() => {
    syncTrayState({ includeProxies: true }).catch(() => {});
  }, 15000);
}

function stopTrayPolling() {
  if (trayPollTimer) {
    clearInterval(trayPollTimer);
    trayPollTimer = null;
  }
}

function startDaemon() {
  return new Promise((resolve, reject) => {
    const paths = resolveSidecarPaths();
    if (!fs.existsSync(paths.daemonBin)) {
      reject(new Error(`未找到守护引擎二进制: ${paths.daemonBin}`));
      return;
    }
    daemonToken = crypto.randomBytes(32).toString("hex");
    const env = {
      ...process.env,
      KUROSHIO_DAEMON_TOKEN: daemonToken,
      KUROSHIO_MIHOMO_BIN: paths.mihomoBin,
      KUROSHIO_SERVICE_BIN: paths.serviceBin,
      KUROSHIO_BUNDLED_RESOURCES_DIR: paths.resDir,
    };

    const proc = spawn(paths.daemonBin, [], {
      env,
      stdio: ["pipe", "pipe", "pipe"],
      windowsHide: true,
    });
    daemonProc = proc;

    let settled = false;
    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        reject(new Error("启动 kuroshio-daemon 超时（10s）"));
      }
    }, 10000);

    const rl = readline.createInterface({ input: proc.stdout });
    rl.on("line", (line) => {
      if (settled) return;
      try {
        const msg = JSON.parse(line.trim());
        if (msg.ready && msg.port) {
          daemonPort = Number(msg.port);
          settled = true;
          clearTimeout(timer);
          resolve();
        }
      } catch {
        // 忽略非 JSON 日志行
      }
    });

    proc.stderr.on("data", (buf) => {
      const txt = buf.toString("utf8").trim();
      if (txt) console.error("[kuroshio-daemon]", txt);
    });

    proc.on("exit", (code, signal) => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        reject(new Error(`kuroshio-daemon 提前退出 (code=${code}, signal=${signal})`));
      }
      daemonProc = null;
      daemonPort = 0;
    });
  });
}

function stopDaemon() {
  return new Promise((resolve) => {
    const proc = daemonProc;
    if (!proc) {
      resolve();
      return;
    }
    daemonProc = null;
    const forceTimer = setTimeout(() => {
      try {
        proc.kill("SIGKILL");
      } catch {
        // ignore
      }
      resolve();
    }, 3000);

    proc.once("exit", () => {
      clearTimeout(forceTimer);
      resolve();
    });

    try {
      proc.stdin.end();
    } catch {
      // ignore
    }
    try {
      proc.kill("SIGTERM");
    } catch {
      clearTimeout(forceTimer);
      resolve();
    }
  });
}

function openSafeExternal(url) {
  if (typeof url === "string" && url.startsWith("https://")) {
    return shell.openExternal(url);
  }
  return Promise.resolve();
}

function createMainWindow() {
  if (mainWindow && !mainWindow.isDestroyed()) {
    mainWindow.show();
    mainWindow.focus();
    return mainWindow;
  }

  const isMac = process.platform === "darwin";
  const isWin = process.platform === "win32";

  const win = new BrowserWindow({
    width: 1180,
    height: 780,
    minWidth: 900,
    minHeight: 600,
    show: false,
    title: "Kuroshio",
    ...(isMac
      ? {
          titleBarStyle: "hiddenInset",
          trafficLightPosition: { x: 16, y: 16 },
          vibrancy: "under-window",
          visualEffectState: "active",
          backgroundColor: "#00000000",
        }
      : {}),
    ...(isWin
      ? {
          titleBarStyle: "hidden",
          titleBarOverlay: {
            color: "#00000000",
            symbolColor: "#64748B",
            height: 40,
          },
          backgroundMaterial: "mica",
        }
      : {}),
    webPreferences: {
      preload: path.join(__dirname, "preload.cjs"),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
    },
  });

  win.webContents.setWindowOpenHandler(({ url }) => {
    openSafeExternal(url);
    return { action: "deny" };
  });

  win.once("ready-to-show", () => {
    if (isWin) win.setSkipTaskbar(false);
    win.show();
    win.focus();
    if (isMac) app.focus({ steal: true });
  });

  win.on("close", () => {
    if (isWin && !win.isDestroyed()) {
      win.setSkipTaskbar(true);
    }
  });

  win.on("closed", () => {
    mainWindow = null;
  });

  const devUrl = process.env.VITE_DEV_SERVER_URL;
  if (devUrl) {
    win.loadURL(devUrl);
  } else {
    win.loadFile(path.join(__dirname, "..", "dist", "index.html"));
  }

  mainWindow = win;
  return win;
}

async function showMainWindow(targetPage = null) {
  if (targetPage) pendingNavPage = String(targetPage);
  if (process.platform === "darwin" && app.dock) {
    await app.dock.show().catch(() => {});
  }
  if (!mainWindow || mainWindow.isDestroyed()) {
    createMainWindow();
  } else {
    if (process.platform === "win32") {
      mainWindow.setSkipTaskbar(false);
    }
    if (mainWindow.isMinimized()) {
      mainWindow.restore();
    }
    mainWindow.show();
    mainWindow.focus();
    if (targetPage) {
      pushTrayEvent({ type: "navigate", page: String(targetPage) });
    }
  }
  if (process.platform === "darwin") {
    app.focus({ steal: true });
  }
}

function createTrayHandlers() {
  const afterAction = (msg, refresh = true) => {
    if (msg) notifyUser("Kuroshio", msg);
    if (refresh) pushTrayEvent({ type: "refresh", message: msg || "" });
  };
  const onErr = (err) => notifyUser("Kuroshio 操作失败", err?.message || String(err));

  return {
    onShowWindow: () => showMainWindow(),
    onNavigate: (targetPage) => showMainWindow(targetPage),
    onSetMode: (mode) =>
      callDaemon("set_proxy_mode", { mode })
        .then(() => afterAction(`已切换至 ${String(mode).toUpperCase()} 模式`))
        .catch(onErr),
    onSwitchZone: (zone) =>
      callDaemon("switch_hub_zone", { zoneGroup: zone })
        .then(() => afterAction(`已切换至 ${zone}`))
        .catch(onErr),
    onSelectProxy: (group, target) =>
      callDaemon("select_proxy", { group, target })
        .then(() => afterAction(`${group} → ${target}`))
        .catch(onErr),
    onTestGroup: (group) =>
      callDaemon("test_group_delay", { group })
        .then(() => afterAction(`已完成分组测速：${group}`))
        .catch(onErr),
    onActivateProfile: (id, name) =>
      callDaemon("activate_profile", { id })
        .then(() => afterAction(`已切换订阅：${name || id}`))
        .catch(onErr),
    onRefreshProfile: (id, name) =>
      callDaemon("refresh_profile", { id })
        .then(() => afterAction(`已刷新订阅：${name || id}`))
        .catch(onErr),
    onSetTakeoverMode: (mode) => {
      const labels = {
        off: "已关闭代理接管",
        system_proxy: "仅系统代理（:7897）",
        mixed_tun: "混合 TUN（系统代理 + TUN 兜底）",
        global_tun: "全局 TUN（全机强制严格接管）",
      };
      callDaemon("set_takeover_mode", { mode })
        .then(() => afterAction(`接管模式：${labels[mode] || mode}`))
        .catch(onErr);
    },
    onToggleSystemProxy: (enable) =>
      callDaemon("set_system_proxy", { enable })
        .then(() => afterAction(enable ? "系统代理已开启" : "系统代理已关闭"))
        .catch(onErr),
    onToggleTun: (enable) =>
      callDaemon("set_tun_enabled", { enable })
        .then(() => afterAction(enable ? "TUN 模式已开启" : "TUN 模式已关闭"))
        .catch(onErr),
    onCopyTerminalCmd: () => {
      const cmd = buildTerminalProxyCommand(trayState.config?.ports?.mixed_port, process.platform);
      clipboard.writeText(cmd);
      afterAction("终端代理命令已复制到剪贴板", false);
    },
    onCloseAllConnections: () =>
      callDaemon("close_all_connections")
        .then(() => afterAction("已打断全部活跃连接"))
        .catch(onErr),
    onRestartMihomo: () =>
      callDaemon("restart_mihomo")
        .then(() => afterAction("Mihomo 内核已重启"))
        .catch(onErr),
    onRunCfOptimize: () => {
      notifyUser("Kuroshio", "正在并发探测 Cloudflare 优选节点...");
      callDaemon("run_cf_optimize")
        .then((res) => afterAction(res?.message || "CF 优选测速已完成"))
        .catch(onErr);
    },
    onFetchVpsLedger: () =>
      callDaemon("fetch_vps_ledger")
        .then(() => afterAction("VPS 流量账本已刷新"))
        .catch(onErr),
    onOpenHubWeb: (url) => openSafeExternal(url),
    onOpenConfigDir: () => {
      const dir = getConfigDir();
      fs.mkdirSync(dir, { recursive: true });
      shell.openPath(dir).catch(() => {});
    },
    onQuit: () => {
      isQuitting = true;
      app.quit();
    },
  };
}

function refreshTrayMenu(force = false) {
  if (!tray) return;
  tray.setToolTip(buildTrayTooltip(trayState));
  const template = buildTrayMenuTemplate(trayState, createTrayHandlers());
  const fp = computeMenuFingerprint(template);
  if (!force && fp === lastMenuFingerprint) return;
  lastMenuFingerprint = fp;
  tray.setContextMenu(Menu.buildFromTemplate(template));
}

function createTray() {
  const { trayIcon } = resolveSidecarPaths();
  let img = nativeImage.createFromPath(trayIcon);
  if (process.platform === "darwin" && !img.isEmpty()) {
    img = img.resize({ width: 18, height: 18 });
  }
  tray = new Tray(img);
  tray.setToolTip("Kuroshio");
  tray.on("click", () => {
    if (process.platform !== "darwin") {
      showMainWindow();
    }
  });
  tray.on("double-click", () => {
    if (process.platform !== "darwin") {
      showMainWindow();
    }
  });
  refreshTrayMenu(true);
}

ipcMain.handle("kuroshio:invoke", async (_event, cmd, args) => {
  return callDaemon(String(cmd), args && typeof args === "object" ? args : {});
});

ipcMain.handle("kuroshio:open-external", async (_event, url) => {
  await openSafeExternal(url);
});

ipcMain.handle("kuroshio:consume-pending-nav", async () => {
  const page = pendingNavPage;
  pendingNavPage = null;
  return page;
});

app.on("activate", () => {
  showMainWindow();
});

app.on("open-url", (event) => {
  event.preventDefault();
  showMainWindow();
});

app.on("window-all-closed", () => {
  // 关闭窗口后保持托盘与 Rust 引擎常驻（释放渲染进程内存），并从程序坞/Cmd+Tab 隐藏
  if (process.platform === "darwin" && !isQuitting && app.dock) {
    app.dock.hide();
  }
});

app.on("before-quit", (event) => {
  stopTrayPolling();
  if (isQuitting && !daemonProc) return;
  isQuitting = true;
  if (daemonProc) {
    event.preventDefault();
    stopDaemon().finally(() => {
      app.exit(0);
    });
  }
});

app.whenReady().then(async () => {
  try {
    await startDaemon();
  } catch (err) {
    console.error("[kuroshio-electron] 守护进程启动失败:", err);
  }
  createTray();
  syncTrayState({ includeBootstrap: true, includeProxies: true, includeService: true }).catch(() => {});
  startTrayPolling();
  createMainWindow();
});
