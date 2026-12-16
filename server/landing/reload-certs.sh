#!/usr/bin/env bash
# Kuroshio Atomic Certificate Reload Hook (serialized via flock)
set -euo pipefail

LOCK_FILE="/run/lock/kuroshio-cert-reload.lock"
NOTIFY_BIN="/usr/local/bin/kuroshio-notify.py"

exec 9>"$LOCK_FILE"
flock -w 30 9

notify_err() {
    local msg="$1"
    if [ -x "$NOTIFY_BIN" ]; then
        /usr/bin/python3 "$NOTIFY_BIN" --level crit "证书热重载失败" "$msg" || true
    fi
    echo "ERROR: $msg" >&2
    exit 1
}

if command -v nginx >/dev/null 2>&1; then
    nginx -t || notify_err "nginx -t 语法校验未通过，已中止证书重载"
    systemctl reload nginx || notify_err "systemctl reload nginx 失败"
fi

if command -v sing-box >/dev/null 2>&1 && [ -f /etc/sing-box/config.json ]; then
    sing-box check -c /etc/sing-box/config.json || notify_err "sing-box check 校验失败"
    systemctl reload sing-box || systemctl restart sing-box || notify_err "sing-box 证书重载失败"
fi

echo "kuroshio reload-certs: OK"
