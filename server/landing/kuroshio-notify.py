#!/usr/bin/env python3
"""Kuroshio Unified Multi-Channel Notifier.

Supports: wecom | telegram | bark | dingtalk | feishu | webhook | none
Config file: /var/lib/kuroshio/notify.env (0600, managed by kuroshio-console or deploy.py)
Usage:
  kuroshio-notify.py [--force-test] [--level info|warn|crit] <title> <body>
"""

import argparse
import base64
import hashlib
import hmac
import json
import os
import sys
import syslog
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Dict, Tuple

ENV_PATH = Path(os.environ.get("KUROSHIO_NOTIFY_ENV", "/var/lib/kuroshio/notify.env"))
CACHE_PATH = Path(os.environ.get("KUROSHIO_NOTIFY_CACHE", "/var/lib/kuroshio/notify-cache.json"))
LOG_PATH = Path(os.environ.get("KUROSHIO_NOTIFY_LOG", "/var/log/kuroshio-notify.log"))
DEDUP_WINDOW_SEC = 1800


def log_line(msg: str) -> None:
    ts = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())
    line = f"{ts} {msg}"
    try:
        syslog.openlog("kuroshio-notify", syslog.LOG_PID, syslog.LOG_DAEMON)
        syslog.syslog(syslog.LOG_INFO, msg)
    except Exception:
        pass
    try:
        LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
        with open(LOG_PATH, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except Exception:
        pass


def load_env(path: Path) -> Dict[str, str]:
    out: Dict[str, str] = {}
    if not path.is_file():
        return out
    for raw in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        k = k.strip()
        v = v.strip().strip('"').strip("'")
        out[k] = v
    return out


def is_allowed_https_url(url: str, allowed_hosts: Tuple[str, ...] = ()) -> bool:
    try:
        u = urllib.parse.urlparse(url)
    except Exception:
        return False
    if u.scheme != "https" or not u.hostname:
        return False
    host = u.hostname.lower()
    if host in ("localhost", "127.0.0.1", "::1") or host.startswith("169.254.") or host.startswith("10."):
        return False
    if allowed_hosts and host not in allowed_hosts:
        return False
    return True


def post_json(url: str, payload: dict, timeout: int = 12) -> Tuple[bool, str]:
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json; charset=utf-8", "User-Agent": "Kuroshio-Notify/1.0"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            code = resp.getcode()
            body = resp.read(512).decode("utf-8", errors="ignore")
            return (200 <= code < 300), f"HTTP {code}: {body[:180]}"
    except Exception as exc:
        return False, str(exc)


def send_wecom(env: Dict[str, str], title: str, body: str) -> Tuple[bool, str]:
    url = env.get("WECOM_WEBHOOK", "").strip()
    if not is_allowed_https_url(url, ("qyapi.weixin.qq.com",)):
        return False, "invalid WeCom webhook URL"
    ok, detail = post_json(url, {"msgtype": "markdown", "markdown": {"content": f"### {title}\n{body}"}})
    if ok and '"errcode":0' not in detail.replace(" ", ""):
        return False, detail
    return ok, detail


def send_telegram(env: Dict[str, str], title: str, body: str) -> Tuple[bool, str]:
    token = env.get("TG_BOT_TOKEN", "").strip()
    chat_id = env.get("TG_CHAT_ID", "").strip()
    if not token or not chat_id:
        return False, "missing TG_BOT_TOKEN or TG_CHAT_ID"
    url = f"https://api.telegram.org/bot{token}/sendMessage"
    return post_json(url, {"chat_id": chat_id, "text": f"{title}\n\n{body}", "disable_web_page_preview": True})


def send_bark(env: Dict[str, str], title: str, body: str) -> Tuple[bool, str]:
    base = env.get("BARK_URL", "").strip().rstrip("/")
    if not is_allowed_https_url(base):
        return False, "invalid Bark HTTPS URL"
    return post_json(base, {"title": title, "body": body, "group": "Kuroshio"})


def send_dingtalk(env: Dict[str, str], title: str, body: str) -> Tuple[bool, str]:
    url = env.get("DINGTALK_WEBHOOK", "").strip()
    if not is_allowed_https_url(url, ("oapi.dingtalk.com",)):
        return False, "invalid DingTalk webhook URL"
    secret = env.get("DINGTALK_SECRET", "").strip()
    if secret:
        ts_ms = str(int(time.time() * 1000))
        sig_raw = f"{ts_ms}\n{secret}".encode("utf-8")
        sig = urllib.parse.quote_plus(base64.b64encode(hmac.new(secret.encode("utf-8"), sig_raw, hashlib.sha256).digest()))
        sep = "&" if "?" in url else "?"
        url = f"{url}{sep}timestamp={ts_ms}&sign={sig}"
    return post_json(url, {"msgtype": "markdown", "markdown": {"title": title, "text": f"### {title}\n{body}"}})


def send_feishu(env: Dict[str, str], title: str, body: str) -> Tuple[bool, str]:
    url = env.get("FEISHU_WEBHOOK", "").strip()
    if not is_allowed_https_url(url, ("open.feishu.cn", "open.larksuite.com")):
        return False, "invalid Feishu/Lark webhook URL"
    payload = {"msg_type": "text", "content": {"text": f"{title}\n{body}"}}
    secret = env.get("FEISHU_SECRET", "").strip()
    if secret:
        ts_s = str(int(time.time()))
        sign_str = f"{ts_s}\n{secret}".encode("utf-8")
        sign = base64.b64encode(hmac.new(sign_str, b"", hashlib.sha256).digest()).decode("ascii")
        payload["timestamp"] = ts_s
        payload["sign"] = sign
    return post_json(url, payload)


def send_webhook(env: Dict[str, str], title: str, body: str, level: str) -> Tuple[bool, str]:
    url = env.get("WEBHOOK_URL", "").strip()
    if not is_allowed_https_url(url):
        return False, "invalid custom HTTPS webhook URL"
    return post_json(url, {"source": "kuroshio", "level": level, "title": title, "body": body, "ts": int(time.time())})


def should_dedup(title: str, body: str) -> bool:
    fp = hashlib.sha256(f"{title}|{body}".encode("utf-8")).hexdigest()[:16]
    now = int(time.time())
    cache: Dict[str, int] = {}
    try:
        if CACHE_PATH.is_file():
            cache = json.loads(CACHE_PATH.read_text(encoding="utf-8"))
    except Exception:
        cache = {}
    last_ts = int(cache.get(fp, 0))
    if now - last_ts < DEDUP_WINDOW_SEC:
        return True
    cache = {k: v for k, v in cache.items() if now - int(v) < DEDUP_WINDOW_SEC * 4}
    cache[fp] = now
    try:
        CACHE_PATH.parent.mkdir(parents=True, exist_ok=True)
        tmp = CACHE_PATH.with_suffix(".tmp")
        tmp.write_text(json.dumps(cache), encoding="utf-8")
        os.replace(tmp, CACHE_PATH)
    except Exception:
        pass
    return False


def main() -> int:
    parser = argparse.ArgumentParser(description="Kuroshio multi-channel notifier")
    parser.add_argument("--force-test", action="store_true", help="Bypass dedup and report send result strictly")
    parser.add_argument("--level", choices=("info", "warn", "crit"), default="warn")
    parser.add_argument("title")
    parser.add_argument("body")
    args = parser.parse_args()

    env = load_env(ENV_PATH)
    provider = env.get("NOTIFY_PROVIDER", "none").strip().lower()
    if not provider or provider == "none":
        if env.get("WECOM_WEBHOOK"):
            provider = "wecom"
        else:
            log_line(f"skip provider=none title={args.title}")
            return 0 if not args.force_test else 1

    if not args.force_test and should_dedup(args.title, args.body):
        log_line(f"dedup provider={provider} title={args.title}")
        return 0

    dispatch = {
        "wecom": lambda: send_wecom(env, args.title, args.body),
        "telegram": lambda: send_telegram(env, args.title, args.body),
        "bark": lambda: send_bark(env, args.title, args.body),
        "dingtalk": lambda: send_dingtalk(env, args.title, args.body),
        "feishu": lambda: send_feishu(env, args.title, args.body),
        "webhook": lambda: send_webhook(env, args.title, args.body, args.level),
    }
    fn = dispatch.get(provider)
    if fn is None:
        log_line(f"error unknown_provider={provider}")
        return 1

    ok, detail = fn()
    log_line(f"sent provider={provider} ok={int(ok)} level={args.level} title={args.title}")
    if not ok:
        print(f"notify failed ({provider}): {detail}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
