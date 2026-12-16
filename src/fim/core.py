"""Directory fingerprinting: SHA-256 manifests, diffs, HMAC signing.

A manifest records every regular file (hash, size, mtime) and every
symlink (target, unfollowed) under a root directory.  Content changes
are detected by hash; timestamp-only touches are reported separately
so routine `touch`/backup restores do not look like tampering.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import time
from pathlib import Path
from typing import Dict, Union

MANIFEST_VERSION = 1
_CHUNK = 65536


def hash_file(path: Union[str, Path]) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(_CHUNK), b""):
            digest.update(chunk)
    return digest.hexdigest()


def build_manifest(root: Union[str, Path]) -> Dict:
    root = Path(root)
    if not root.is_dir():
        raise ValueError("root is not a directory: %s" % root)
    files: Dict[str, Dict] = {}
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames.sort()
        for name in sorted(filenames):
            full = Path(dirpath) / name
            rel = full.relative_to(root).as_posix()
            if full.is_symlink():
                files[rel] = {"type": "symlink", "target": os.readlink(full)}
                continue
            st = full.stat()
            files[rel] = {
                "type": "file",
                "sha256": hash_file(full),
                "size": st.st_size,
                "mtime": round(st.st_mtime, 6),
            }
        # symlinked directories appear in dirnames; record + do not descend
        for name in list(dirnames):
            full = Path(dirpath) / name
            if full.is_symlink():
                rel = full.relative_to(root).as_posix()
                files[rel] = {"type": "symlink", "target": os.readlink(full)}
                dirnames.remove(name)
    return {"version": MANIFEST_VERSION, "created_ts": time.time(), "files": files}


def canonical_bytes(manifest: Dict) -> bytes:
    """Stable JSON (sorted keys, compact) of a manifest sans signature."""
    body = {k: v for k, v in manifest.items() if k != "signature"}
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sign_manifest(manifest: Dict, key: bytes) -> Dict:
    """Return a copy of the manifest with an HMAC-SHA256 signature attached."""
    import copy
    signed = copy.deepcopy(manifest)
    signed.pop("signature", None)
    sig = hmac.new(key, canonical_bytes(signed), hashlib.sha256).hexdigest()
    signed["signature"] = {"alg": "hmac-sha256", "value": sig}
    return signed


def verify_manifest(manifest: Dict, key: bytes) -> bool:
    entry = manifest.get("signature") or {}
    if entry.get("alg") != "hmac-sha256" or not entry.get("value"):
        return False
    expected = hmac.new(key, canonical_bytes(manifest), hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, str(entry["value"]))


def save_manifest(manifest: Dict, path: Union[str, Path]) -> None:
    Path(path).write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n",
                          encoding="utf-8")


def load_manifest(path: Union[str, Path]) -> Dict:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict) or "files" not in data:
        raise ValueError("not a FIM manifest (missing 'files')")
    return data


def diff_manifests(old: Dict, new: Dict) -> Dict:
    old_files = old.get("files", {})
    new_files = new.get("files", {})
    added = sorted(set(new_files) - set(old_files))
    removed = sorted(set(old_files) - set(new_files))
    modified = []
    mtime_only = []
    unchanged = 0
    for rel in sorted(set(old_files) & set(new_files)):
        o, n = old_files[rel], new_files[rel]
        if o != n and (o.get("sha256") != n.get("sha256") or o.get("type") != n.get("type")
                       or o.get("target") != n.get("target")):
            modified.append({"path": rel, "old_sha256": o.get("sha256"),
                             "new_sha256": n.get("sha256"),
                             "old_size": o.get("size"), "new_size": n.get("size")})
        elif o.get("mtime") != n.get("mtime"):
            mtime_only.append(rel)
        else:
            unchanged += 1
    return {"added": added, "removed": removed, "modified": modified,
            "mtime_only": mtime_only, "unchanged": unchanged}


def check_root(manifest: Dict, root: Union[str, Path]) -> Dict:
    fresh = build_manifest(root)
    return diff_manifests(manifest, fresh)


def has_changes(diff: Dict) -> bool:
    return bool(diff["added"] or diff["removed"] or diff["modified"])
