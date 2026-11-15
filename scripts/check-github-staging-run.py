#!/usr/bin/env python3
"""Replay retained GitHub staging run records and downloaded artifact ZIP digests."""

import argparse
import json
import zipfile
from pathlib import Path

from certweaver.github_staging_run import InvalidEvidence, replay


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("snapshots", type=Path)
    parser.add_argument("--provenance-report", type=Path, required=True)
    parser.add_argument("--approval-policy", type=Path, required=True)
    args = parser.parse_args()
    try:
        result = replay(args.snapshots, args.provenance_report, args.approval_policy)
    except InvalidEvidence as exc:
        print(f"ERROR: {exc}")
        return 2
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError,
            zipfile.BadZipFile, RuntimeError, NotImplementedError):
        print("ERROR: incomplete or malformed GitHub staging run evidence")
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
