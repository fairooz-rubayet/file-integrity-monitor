# File Integrity Monitor (FIM)

[![CI](https://github.com/fairooz-rubayet/file-integrity-monitor/actions/workflows/ci.yml/badge.svg)](https://github.com/fairooz-rubayet/file-integrity-monitor/actions/workflows/ci.yml)
[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

**Tamper-evident directory baselines** — SHA-256 manifests of every file
(hash, size, mtime), symlink records without following them, content-change
detection that separates real modifications from harmless timestamp touches,
and optional HMAC-SHA256 signing so the baseline itself cannot be quietly
rewritten. Zero dependencies, pure stdlib Python.

## Quick start

```bash
git clone https://github.com/fairooz-rubayet/file-integrity-monitor.git
cd file-integrity-monitor
pip install -e ".[test]"

fim init /etc/myapp --out baseline.json --key-file /root/fim.key   # signed baseline
fim check /etc/myapp --manifest baseline.json --key-file /root/fim.key
echo "exit code: $?"        # 1 = changes detected, 2 = bad signature

fim diff baseline.json later.json
fim demo
```

```python
from fim import build_manifest, check_root, sign_manifest, verify_manifest

manifest = sign_manifest(build_manifest("/etc/myapp"), b"my-signing-key")
diff = check_root(manifest, "/etc/myapp")   # added / removed / modified / mtime_only
```

## How it works

```mermaid
flowchart LR
    ROOT[directory tree] --> HASH[SHA-256 per file<br/>chunked streaming]
    HASH --> MAN[manifest JSON<br/>sorted, canonical]
    MAN -->|optional| SIGN[HMAC-SHA256 signature]
    ROOT2[later walk] --> HASH2[fresh hashes]
    HASH2 --> DIFF[diff: added / removed<br/>modified / mtime-only]
    SIGN --> VERIFY{signature ok?}
    VERIFY --> DIFF
```

Key properties:

- **Content-addressed:** a file counts as modified only when its SHA-256
  (or type/target for symlinks) changes. Pure `touch` operations land in
  `mtime_only`, reported but not treated as tampering.
- **Symlinks are recorded, never followed** — a planted link or retargeted
  link shows up as its own entry; content outside the tree is untouched.
- **Canonical signing:** the HMAC covers a sorted-keys, compact JSON form,
  so signatures are stable regardless of dict ordering; verification uses
  `hmac.compare_digest`.
- **Exit codes for scripting:** `check` returns 1 on detected changes and
  2 on signature failure, so cron/CI can alert on either.

## Demo output

```text
$ fim demo
baseline: 2 files, signature verifies: True, tampered manifest rejected: True
added:     new.txt
removed:   bin.dat
modified:  etc/app.conf
mtime-only: (none)
unchanged: 0 file(s)
demo OK: tampering detected
```

## Package layout

```text
src/fim/
├── core.py   # hashing, manifest build/save/load, sign/verify, diff/check
└── cli.py    # fim init|check|diff|demo
```

## Testing

```bash
pip install -e ".[test]"
pytest
```

**17 tests** cover: hashes against independent `hashlib` values, manifest
save/load, all diff categories (added/removed/modified/mtime-only/clean),
symlink recording, HMAC sign/verify including tamper rejection and
key-order stability, and the full CLI cycle (init → clean check → modify →
exit 1, bad key → exit 2, manifest-to-manifest diff).

## Limitations and future work

- **TOCTOU:** hashing reads files live; a sufficiently privileged attacker
  can race or restore content between checks. FIM detects change between
  baselines, it is not a prevention mechanism.
- Empty directories are not tracked (only files and symlinks).
- Hard links, xattrs, ACLs and ownership changes are not recorded (only
  content, size, mtime, symlink targets).
- Very large trees cost a full read per check; incremental/merkle-tree
  schemes are the natural optimisation.
- Key management is external: protect the signing key like any credential;
  consider storing manifests off-host (the signature makes tampering
  detectable, not impossible to delete).

## License

[MIT](LICENSE)
