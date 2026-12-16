"""Command-line interface: ``fim``.

Usage:
    fim init ROOT --out manifest.json [--key-file KEY]
    fim check ROOT --manifest manifest.json [--key-file KEY]   (exit 1 if changed)
    fim diff OLD.json NEW.json                                  (exit 1 if different)
    fim demo
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from pathlib import Path
from typing import Optional, Sequence

from .core import (
    build_manifest,
    check_root,
    diff_manifests,
    has_changes,
    load_manifest,
    save_manifest,
    sign_manifest,
    verify_manifest,
)


def _resolve_key(args) -> Optional[bytes]:
    if getattr(args, "key_file", None):
        return Path(args.key_file).read_bytes().strip()
    env = os.environ.get("FIM_KEY")
    return env.encode("utf-8") if env else None


def _print_diff(diff: dict) -> None:
    print("added:     %s" % (", ".join(diff["added"]) or "(none)"))
    print("removed:   %s" % (", ".join(diff["removed"]) or "(none)"))
    print("modified:  %s" % (", ".join(m["path"] for m in diff["modified"]) or "(none)"))
    print("mtime-only:%s" % ((" " + ", ".join(diff["mtime_only"])) if diff["mtime_only"] else " (none)"))
    print("unchanged: %d file(s)" % diff["unchanged"])


def _cmd_init(args) -> int:
    manifest = build_manifest(args.root)
    key = _resolve_key(args)
    if key:
        manifest = sign_manifest(manifest, key)
    save_manifest(manifest, args.out)
    print("manifest: %d entries -> %s%s" % (
        len(manifest["files"]), args.out, " (signed)" if key else " (unsigned)"))
    return 0


def _cmd_check(args) -> int:
    manifest = load_manifest(args.manifest)
    key = _resolve_key(args)
    if key:
        if not verify_manifest(manifest, key):
            print("error: manifest signature verification FAILED", file=sys.stderr)
            return 2
        print("signature: OK")
    diff = check_root(manifest, args.root)
    _print_diff(diff)
    if has_changes(diff):
        print("RESULT: CHANGES DETECTED")
        return 1
    print("RESULT: clean")
    return 0


def _cmd_diff(args) -> int:
    diff = diff_manifests(load_manifest(args.old), load_manifest(args.new))
    print(json.dumps(diff, indent=2))
    return 1 if has_changes(diff) else 0


def _cmd_demo() -> int:
    print("fim demo")
    print("-" * 64)
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / "tree"
        (root / "etc").mkdir(parents=True)
        (root / "etc" / "app.conf").write_text("mode=production\n", encoding="utf-8")
        (root / "bin.dat").write_bytes(bytes(range(256)))
        key = b"demo-signing-key"
        manifest = sign_manifest(build_manifest(root), key)
        assert verify_manifest(manifest, key)
        tampered = json.loads(json.dumps(manifest))
        tampered["files"]["etc/app.conf"]["sha256"] = "0" * 64
        assert not verify_manifest(tampered, key)
        print("baseline: %d files, signature verifies: True, tampered manifest rejected: True"
              % len(manifest["files"]))

        (root / "etc" / "app.conf").write_text("mode=debug\n", encoding="utf-8")
        (root / "new.txt").write_text("planted\n", encoding="utf-8")
        (root / "bin.dat").unlink()
        diff = check_root(manifest, root)
        _print_diff(diff)
        assert diff["added"] == ["new.txt"]
        assert diff["removed"] == ["bin.dat"]
        assert [m["path"] for m in diff["modified"]] == ["etc/app.conf"]
    print("demo OK: tampering detected")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="fim", description="File integrity monitor (SHA-256 baselines)")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("demo", help="baseline, tamper, and detection walkthrough")

    p_init = sub.add_parser("init", help="create a signed/unsigned baseline manifest")
    p_init.add_argument("root")
    p_init.add_argument("--out", default="manifest.json")
    p_init.add_argument("--key-file", default=None)

    p_check = sub.add_parser("check", help="compare a root against its manifest (exit 1 on change)")
    p_check.add_argument("root")
    p_check.add_argument("--manifest", default="manifest.json")
    p_check.add_argument("--key-file", default=None)

    p_diff = sub.add_parser("diff", help="diff two manifest files (exit 1 on change)")
    p_diff.add_argument("old")
    p_diff.add_argument("new")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "demo":
        return _cmd_demo()
    if args.command == "init":
        return _cmd_init(args)
    if args.command == "check":
        return _cmd_check(args)
    return _cmd_diff(args)


if __name__ == "__main__":
    sys.exit(main())
