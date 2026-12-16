"""fim: file integrity monitoring with signed SHA-256 manifests.

Quick start::

    from fim import build_manifest, check_root, sign_manifest, verify_manifest

    manifest = sign_manifest(build_manifest("."), b"my-secret-key")
    diff = check_root(manifest, ".")   # {"added": [...], "removed": [...], ...}
"""
from .core import (
    build_manifest,
    check_root,
    diff_manifests,
    has_changes,
    hash_file,
    load_manifest,
    save_manifest,
    sign_manifest,
    verify_manifest,
)

__version__ = "0.1.0"

__all__ = [
    "build_manifest",
    "check_root",
    "diff_manifests",
    "has_changes",
    "hash_file",
    "load_manifest",
    "save_manifest",
    "sign_manifest",
    "verify_manifest",
    "__version__",
]
