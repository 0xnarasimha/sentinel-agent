#!/usr/bin/env python3
"""Download the local ONNX injection classifier into models/deberta-injection-onnx/.

Sentinel-Agent runs fully offline at inference time. This script is the only step
that touches the network, and you run it exactly once. After it finishes, the
classifier loads from local files with no outbound calls.

Usage:
    .venv/bin/python scripts/fetch_model.py
    .venv/bin/python scripts/fetch_model.py --dest /some/other/dir
"""

from __future__ import annotations

import argparse
import shutil
import sys
from pathlib import Path

REPO = "protectai/deberta-v3-base-prompt-injection-v2"
FILES = (
    "onnx/model.onnx",
    "onnx/tokenizer.json",
    "onnx/config.json",
    "onnx/tokenizer_config.json",
)
DEFAULT_DEST = Path(__file__).resolve().parent.parent / "models" / "deberta-injection-onnx"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dest", type=Path, default=DEFAULT_DEST)
    parser.add_argument("--agentguard", action="store_true", help="Fetch the separate CPU tool-risk classifier")
    args = parser.parse_args()

    if args.agentguard:
        from huggingface_hub import snapshot_download

        dest = DEFAULT_DEST.parent / "agentguard-risk-distilbert" if args.dest == DEFAULT_DEST else args.dest
        snapshot_download(
            "taran1812/agentguard-risk-distilbert", revision="2a7cee7cc93ce630060b8f54252691362add6226",
            local_dir=dest, allow_patterns=["model.safetensors", "config.json", "tokenizer*.json", "README.md"],
        )
        print(f"AgentGuard checkpoint: {dest}")
        return 0

    try:
        from huggingface_hub import hf_hub_download
    except ImportError:
        print(
            "huggingface_hub is required:\n"
            "  uv pip install --python .venv/bin/python huggingface_hub",
            file=sys.stderr,
        )
        return 1

    args.dest.mkdir(parents=True, exist_ok=True)
    for filename in FILES:
        target = args.dest / Path(filename).name
        if target.is_file() and target.stat().st_size > 0:
            print(f"skip   {target.name:<24} {target.stat().st_size / 1e6:>7.1f} MB (already present)")
            continue
        print(f"fetch  {filename} ...")
        cached = hf_hub_download(REPO, filename)
        shutil.copy2(cached, target)
        print(f"   ->  {target.name:<24} {target.stat().st_size / 1e6:>7.1f} MB")

    total = sum(p.stat().st_size for p in args.dest.iterdir() if p.is_file()) / 1e6
    print(f"\nDone. {args.dest} holds {total:.0f} MB. Inference is now fully offline.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
