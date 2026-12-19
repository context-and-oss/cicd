#!/usr/bin/env python3
"""Rehearse four synthetic sandbox profiles offline.

The hosted consumer guard runs independently on both release paths.

Only the trusted collector can establish the origin of the results. Supply
observed workflow and module revisions, never the requested ref as a fallback.
See scripts/README.md for the layout and the limits of this offline check.
"""
from __future__ import annotations

import argparse
from pathlib import Path
import sys
import tarfile
import zipfile

from _candidate import valid_sha
from release_candidate import PROFILES, check_profile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", required=True)
    parser.add_argument("--results", required=True, type=Path)
    args = parser.parse_args()
    if not valid_sha(args.candidate):
        parser.error("--candidate requires a full lowercase commit SHA")
    if not args.results.is_dir():
        parser.error("--results requires a downloaded results directory")
    print("Offline rehearsal only. Release decisions use the hosted consumer guard.")
    repos = set()
    for profile in PROFILES:
        try:
            repo = check_profile(args.results / profile, profile, args.candidate)
            identity = repo.rstrip("/").lower()
            if identity in repos:
                raise ValueError("reused a sandbox repository")
            repos.add(identity)
            print(f"{profile} passed")
        except (ValueError, KeyError, TypeError, AttributeError, OSError, tarfile.TarError,
                zipfile.BadZipFile, RuntimeError) as exc:
            print(f"{profile} failed: {exc}", file=sys.stderr)
    return 0 if len(repos) == len(PROFILES) else 1


if __name__ == "__main__":
    sys.exit(main())
