#!/usr/bin/env python3
"""Kuroshio Multimodal Coding Agent Image Slimmer (Zero-Dep Stdlib).

Downscales oversized screenshots before uploading to multimodal LLM/Coding Agent APIs,
using macOS native `sips` or Linux `ffmpeg`/`convert` when available.
"""

import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path


def slim_image(src: Path, dst: Path, max_edge: int, quality: int) -> bool:
    if not src.is_file():
        print(f"ERROR: file not found: {src}", file=sys.stderr)
        return False

    orig_size = src.stat().st_size
    dst.parent.mkdir(parents=True, exist_ok=True)

    if shutil.which("sips"):
        cmd = [
            "sips", "-Z", str(max_edge),
            "-s", "format", "jpeg",
            "-s", "formatOptions", str(quality),
            str(src), "--out", str(dst),
        ]
    elif shutil.which("ffmpeg"):
        qscale = max(2, min(31, int(31 - (quality / 100.0) * 29)))
        cmd = [
            "ffmpeg", "-y", "-loglevel", "error", "-i", str(src),
            "-vf", f"scale='min({max_edge},iw)':'min({max_edge},ih)':force_original_aspect_ratio=decrease",
            "-q:v", str(qscale), str(dst),
        ]
    elif shutil.which("convert"):
        cmd = ["convert", str(src), "-resize", f"{max_edge}x{max_edge}>", "-quality", str(quality), str(dst)]
    else:
        shutil.copy2(src, dst)
        print(f"WARN: no sips/ffmpeg/convert found; copied original ({orig_size} B)")
        return True

    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        print(f"ERROR: image slim failed: {r.stderr.strip()}", file=sys.stderr)
        return False

    new_size = dst.stat().st_size
    pct = (1.0 - new_size / max(1, orig_size)) * 100.0
    print(f"slimmed {src.name}: {orig_size/1024:.1f} KB -> {new_size/1024:.1f} KB (-{pct:.1f}%) -> {dst}")
    return True


def main() -> int:
    parser = argparse.ArgumentParser(description="Slim oversized images for multimodal Coding Agents")
    parser.add_argument("input", help="Source image path")
    parser.add_argument("-o", "--output", default="", help="Output JPEG path (default: <stem>.slim.jpg)")
    parser.add_argument("--max-edge", type=int, default=1600)
    parser.add_argument("--quality", type=int, default=82)
    args = parser.parse_args()

    src = Path(args.input).expanduser().resolve()
    dst = Path(args.output).expanduser().resolve() if args.output else src.with_suffix(".slim.jpg")
    return 0 if slim_image(src, dst, args.max_edge, args.quality) else 1


if __name__ == "__main__":
    sys.exit(main())
