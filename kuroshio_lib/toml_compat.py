"""Zero-dependency TOML & JSON loader/dumper compatible with Python 3.9+."""

import json
import re
from pathlib import Path
from typing import Any, Dict, List, Tuple

try:
    import tomllib  # Python 3.11+
except ModuleNotFoundError:  # pragma: no cover - Python 3.9/3.10 fallback
    tomllib = None


def _strip_comment(line: str) -> str:
    in_str = None
    escaped = False
    for idx, ch in enumerate(line):
        if in_str:
            if in_str == '"' and escaped:
                escaped = False
            elif in_str == '"' and ch == "\\":
                escaped = True
            elif ch == in_str:
                in_str = None
        else:
            if ch in ('"', "'"):
                in_str = ch
            elif ch == "#":
                return line[:idx]
    return line


def _split_top_level(text: str, sep: str = ",") -> List[str]:
    parts: List[str] = []
    buf: List[str] = []
    in_str = None
    escaped = False
    depth_sq = 0
    depth_cu = 0
    for ch in text:
        if in_str:
            buf.append(ch)
            if in_str == '"' and escaped:
                escaped = False
            elif in_str == '"' and ch == "\\":
                escaped = True
            elif ch == in_str:
                in_str = None
            continue
        if ch in ('"', "'"):
            in_str = ch
            buf.append(ch)
        elif ch == "[":
            depth_sq += 1
            buf.append(ch)
        elif ch == "]":
            depth_sq -= 1
            buf.append(ch)
        elif ch == "{":
            depth_cu += 1
            buf.append(ch)
        elif ch == "}":
            depth_cu -= 1
            buf.append(ch)
        elif ch == sep and depth_sq == 0 and depth_cu == 0:
            item = "".join(buf).strip()
            if item:
                parts.append(item)
            buf = []
        else:
            buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return parts


def _parse_value(raw: str) -> Any:
    s = raw.strip()
    if not s:
        return ""
    if s.startswith('"') and s.endswith('"'):
        return json.loads(s)
    if s.startswith("'") and s.endswith("'"):
        return s[1:-1]
    if s == "true":
        return True
    if s == "false":
        return False
    if s.startswith("[") and s.endswith("]"):
        inner = s[1:-1].strip()
        if not inner:
            return []
        return [_parse_value(item) for item in _split_top_level(inner, ",")]
    if s.startswith("{") and s.endswith("}"):
        inner = s[1:-1].strip()
        obj: Dict[str, Any] = {}
        if not inner:
            return obj
        for pair in _split_top_level(inner, ","):
            if "=" not in pair:
                raise ValueError(f"Invalid inline table entry: {pair}")
            k, v = pair.split("=", 1)
            obj[k.strip().strip('"').strip("'")] = _parse_value(v)
        return obj
    if re.fullmatch(r"[+-]?\d+(?:_\d+)*", s):
        return int(s.replace("_", ""))
    if re.fullmatch(r"[+-]?(?:\d+(?:_\d+)*\.\d+(?:_\d+)*|\d+(?:_\d+)*[eE][+-]?\d+)", s):
        return float(s.replace("_", ""))
    raise ValueError(f"Unsupported TOML value: {s}")


def _bracket_balance(text: str) -> int:
    in_str = None
    escaped = False
    bal = 0
    for ch in text:
        if in_str:
            if in_str == '"' and escaped:
                escaped = False
            elif in_str == '"' and ch == "\\":
                escaped = True
            elif ch == in_str:
                in_str = None
            continue
        if ch in ('"', "'"):
            in_str = ch
        elif ch in "[{":
            bal += 1
        elif ch in "]}":
            bal -= 1
    return bal


def parse_toml_fallback(text: str) -> Dict[str, Any]:
    """Stdlib subset TOML parser for Python 3.9/3.10."""
    root: Dict[str, Any] = {}
    cur: Dict[str, Any] = root
    lines = text.splitlines()
    idx = 0
    n = len(lines)

    while idx < n:
        clean = _strip_comment(lines[idx]).strip()
        idx += 1
        if not clean:
            continue
        if clean.startswith("[[") and clean.endswith("]]"):
            path = [p.strip().strip('"').strip("'") for p in clean[2:-2].split(".")]
            target = root
            for seg in path[:-1]:
                target = target.setdefault(seg, {})
            arr = target.setdefault(path[-1], [])
            if not isinstance(arr, list):
                raise ValueError(f"Key {clean} is not an array of tables")
            new_tbl: Dict[str, Any] = {}
            arr.append(new_tbl)
            cur = new_tbl
            continue
        if clean.startswith("[") and clean.endswith("]"):
            path = [p.strip().strip('"').strip("'") for p in clean[1:-1].split(".")]
            target = root
            for seg in path:
                nxt = target.setdefault(seg, {})
                if isinstance(nxt, list):
                    nxt = nxt[-1]
                target = nxt
            cur = target
            continue
        if "=" not in clean:
            raise ValueError(f"Invalid TOML line {idx}: {clean}")
        key_raw, val_raw = clean.split("=", 1)
        key = key_raw.strip().strip('"').strip("'")
        val_buf = val_raw.strip()
        while _bracket_balance(val_buf) > 0 and idx < n:
            nxt_clean = _strip_comment(lines[idx]).strip()
            idx += 1
            if nxt_clean:
                val_buf += " " + nxt_clean
        cur[key] = _parse_value(val_buf)
    return root


def loads_toml(text: str) -> Dict[str, Any]:
    if tomllib is not None:
        return tomllib.loads(text)
    return parse_toml_fallback(text)


def load_config_file(path: Path) -> Dict[str, Any]:
    raw = path.read_text(encoding="utf-8")
    if path.suffix.lower() == ".json":
        data = json.loads(raw)
        if not isinstance(data, dict):
            raise ValueError("JSON config root must be an object")
        return data
    return loads_toml(raw)


def _toml_str(s: str) -> str:
    return json.dumps(str(s), ensure_ascii=False)


def _toml_key(k: Any) -> str:
    ks = str(k)
    if re.fullmatch(r"[A-Za-z0-9_-]+", ks):
        return ks
    return _toml_str(ks)


def _toml_val(v: Any) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, int):
        return str(v)
    if isinstance(v, float):
        return str(v)
    if isinstance(v, str):
        return _toml_str(v)
    if isinstance(v, list):
        if not v:
            return "[]"
        if all(isinstance(x, dict) for x in v):
            items = []
            for item in v:
                pairs = ", ".join(f"{_toml_key(k)} = {_toml_val(val)}" for k, val in item.items())
                items.append("{ " + pairs + " }")
            return "[\n  " + ",\n  ".join(items) + "\n]"
        if len(v) > 4:
            return "[\n  " + ",\n  ".join(_toml_val(x) for x in v) + "\n]"
        return "[" + ", ".join(_toml_val(x) for x in v) + "]"
    if isinstance(v, dict):
        if not v:
            return "{}"
        pairs = ", ".join(f"{_toml_key(k)} = {_toml_val(val)}" for k, val in v.items())
        return "{ " + pairs + " }"
    return _toml_str(str(v))


def render_cluster_toml(cfg: Dict[str, Any]) -> str:
    """Serialize a cluster config dict into a clean, well-commented cluster.toml."""
    lines: List[str] = [
        "# =============================================================================",
        "# Kuroshio (黑潮) 声明式集群配置文件",
        "# 文档: https://github.com/your-org/kuroshio",
        "# 安全提示: 本文件包含节点密钥，切勿提交到公开 Git 仓库（已被 .gitignore 忽略）",
        "# =============================================================================",
        "",
    ]
    section_notes: List[Tuple[str, str]] = [
        ("project", "1. 品牌与全局基础配置"),
        ("domains", "2. 域名规划（仅需填一个主域名，子域名均支持默认或自定义）"),
        ("cloudflare", "3. Cloudflare DNS / mTLS / 三网优选配置（推荐最小权限 API Token）"),
        ("secrets", "4. 节点密码学凭据（deploy.py init 已自动生成，一般无需改动）"),
        ("landing", "5. 落地主力 VPS（原生 IP 出口，必填）"),
        ("anti_cn", "6. 五大生态防送中巡检、WARP 双出口与 Google AI 粘性锁"),
        ("telemetry", "7. 国内三网回程延迟探测锚点（可按所在省份替换）"),
        ("routing", "8. 智能分流策略（AI 零丢包、视频/混合应用直连落地、锁区直出）"),
        ("console", "9. 纯 Rust 管制台配置（仅回环监听，内存约 1.7 MB）"),
        ("notify", "10. 多通道告警配置（wecom / telegram / bark / dingtalk / feishu / webhook）"),
        ("client", "11. 可选本机客户端 AI 1.35s 对冲加速与零 TUN 守护参数"),
    ]
    for sec, title in section_notes:
        data = cfg.get(sec)
        if not isinstance(data, dict):
            continue
        lines.append(f"# --- {title} ---")
        lines.append(f"[{sec}]")
        for k, v in data.items():
            lines.append(f"{_toml_key(k)} = {_toml_val(v)}")
        lines.append("")

    relays = cfg.get("relays") or []
    lines.append("# --- 12. 阶梯中转专线池（0..N 台；留空即为纯单机落地模式） ---")
    if not relays:
        lines.append("# 当前为纯单机模式（0 台中转）。如需增加中转节点，取消下方注释或参考 examples/multi-relay-pool.toml")
        lines.append("relays = []")
        lines.append("")
    else:
        for idx, relay in enumerate(relays, 1):
            lines.append(f"# 中转节点 #{idx} (优先级 priority={relay.get('priority', idx)})")
            lines.append("[[relays]]")
            for k, v in relay.items():
                lines.append(f"{_toml_key(k)} = {_toml_val(v)}")
            lines.append("")

    return "\n".join(lines).rstrip() + "\n"
