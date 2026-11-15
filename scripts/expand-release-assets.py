"""Expand release archives for scanning without executing their contents."""

from __future__ import annotations

import argparse
import json
import runpy
import tarfile
import zipfile
from pathlib import Path

expand_release = runpy.run_path(
    str(Path(__file__).resolve().parents[1] / "src/certweaver/release_originals.py")
)["expand_release"]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    try:
        print(json.dumps(expand_release(args.source, args.destination), indent=2))
    except (OSError, ValueError, RuntimeError, tarfile.TarError, zipfile.BadZipFile) as exc:
        print(f"ERROR: Release archive inspection failed: {exc}")
        raise SystemExit(1) from exc
