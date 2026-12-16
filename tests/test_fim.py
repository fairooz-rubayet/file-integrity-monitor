"""Tests for manifest building, diffing, signing and the CLI."""
import hashlib
import json
import os
import time

import pytest

from fim import (
    build_manifest,
    check_root,
    diff_manifests,
    has_changes,
    load_manifest,
    save_manifest,
    sign_manifest,
    verify_manifest,
)
from fim.cli import main


@pytest.fixture()
def tree(tmp_path):
    root = tmp_path / "tree"
    (root / "etc").mkdir(parents=True)
    (root / "etc" / "app.conf").write_text("mode=production\n", encoding="utf-8")
    (root / "bin.dat").write_bytes(bytes(range(256)))
    return root


class TestManifest:
    def test_hash_matches_hashlib(self, tree):
        m = build_manifest(tree)
        expected = hashlib.sha256(bytes(range(256))).hexdigest()
        assert m["files"]["bin.dat"]["sha256"] == expected
        assert m["files"]["etc/app.conf"]["size"] == (tree / "etc" / "app.conf").stat().st_size

    def test_missing_root_rejected(self, tmp_path):
        with pytest.raises(ValueError):
            build_manifest(tmp_path / "nope")

    def test_save_load_roundtrip(self, tree, tmp_path):
        m = build_manifest(tree)
        path = tmp_path / "m.json"
        save_manifest(m, path)
        assert load_manifest(path)["files"] == m["files"]

    def test_load_rejects_non_manifest(self, tmp_path):
        path = tmp_path / "bad.json"
        path.write_text('{"hello": 1}', encoding="utf-8")
        with pytest.raises(ValueError):
            load_manifest(path)

    def test_symlink_recorded_not_followed(self, tree):
        try:
            os.symlink(tree / "etc" / "app.conf", tree / "link.conf")
        except (OSError, NotImplementedError):
            pytest.skip("symlink creation not permitted on this platform")
        m = build_manifest(tree)
        entry = m["files"]["link.conf"]
        assert entry["type"] == "symlink"
        assert "app.conf" in entry["target"]


class TestDiff:
    def test_detects_all_change_kinds(self, tree):
        before = build_manifest(tree)
        (tree / "etc" / "app.conf").write_text("mode=debug\n", encoding="utf-8")
        (tree / "new.txt").write_text("planted\n", encoding="utf-8")
        (tree / "bin.dat").unlink()
        diff = check_root(before, tree)
        assert diff["added"] == ["new.txt"]
        assert diff["removed"] == ["bin.dat"]
        assert [m["path"] for m in diff["modified"]] == ["etc/app.conf"]
        assert has_changes(diff) is True

    def test_clean_tree_no_changes(self, tree):
        before = build_manifest(tree)
        diff = check_root(before, tree)
        assert has_changes(diff) is False
        assert diff["unchanged"] == 2

    def test_mtime_only_not_modified(self, tree):
        before = build_manifest(tree)
        target = tree / "etc" / "app.conf"
        st = target.stat()
        os.utime(target, (st.st_atime, st.st_mtime + 500))
        diff = check_root(before, tree)
        assert diff["modified"] == []
        assert diff["mtime_only"] == ["etc/app.conf"]
        assert has_changes(diff) is False

    def test_pure_diff_function(self):
        old = {"files": {"a": {"type": "file", "sha256": "1", "size": 1, "mtime": 1.0}}}
        new = {"files": {"a": {"type": "file", "sha256": "2", "size": 2, "mtime": 2.0}}}
        diff = diff_manifests(old, new)
        assert diff["modified"][0]["old_sha256"] == "1"


class TestSigning:
    def test_sign_verify_roundtrip(self, tree):
        m = sign_manifest(build_manifest(tree), b"secret-key")
        assert verify_manifest(m, b"secret-key") is True
        assert verify_manifest(m, b"wrong-key") is False

    def test_tamper_detected(self, tree):
        m = sign_manifest(build_manifest(tree), b"secret-key")
        m["files"]["etc/app.conf"]["sha256"] = "0" * 64
        assert verify_manifest(m, b"secret-key") is False

    def test_unsigned_fails_verification(self, tree):
        assert verify_manifest(build_manifest(tree), b"any") is False

    def test_signature_stable_across_key_order(self, tree):
        m1 = build_manifest(tree)
        m2 = {"created_ts": m1["created_ts"], "version": m1["version"],
              "files": dict(reversed(list(m1["files"].items())))}
        s1 = sign_manifest(m1, b"k")["signature"]["value"]
        s2 = sign_manifest(m2, b"k")["signature"]["value"]
        assert s1 == s2


class TestCli:
    def test_demo(self, capsys):
        assert main(["demo"]) == 0
        out = capsys.readouterr().out
        assert "demo OK" in out and "CHANGES" not in out

    def test_init_check_cycle(self, tree, tmp_path, capsys):
        manifest = tmp_path / "m.json"
        key = tmp_path / "key.txt"
        key.write_bytes(b"test-key\n")
        assert main(["init", str(tree), "--out", str(manifest),
                     "--key-file", str(key)]) == 0
        assert "(signed)" in capsys.readouterr().out
        assert main(["check", str(tree), "--manifest", str(manifest),
                     "--key-file", str(key)]) == 0
        assert "RESULT: clean" in capsys.readouterr().out
        (tree / "etc" / "app.conf").write_text("mode=pwned\n", encoding="utf-8")
        assert main(["check", str(tree), "--manifest", str(manifest),
                     "--key-file", str(key)]) == 1
        assert "CHANGES DETECTED" in capsys.readouterr().out

    def test_check_bad_signature_exit2(self, tree, tmp_path, capsys):
        manifest = tmp_path / "m.json"
        key = tmp_path / "key.txt"
        key.write_bytes(b"right-key")
        assert main(["init", str(tree), "--out", str(manifest),
                     "--key-file", str(key)]) == 0
        bad = tmp_path / "badkey.txt"
        bad.write_bytes(b"wrong-key")
        assert main(["check", str(tree), "--manifest", str(manifest),
                     "--key-file", str(bad)]) == 2

    def test_diff_command(self, tree, tmp_path, capsys):
        a = tmp_path / "a.json"
        b = tmp_path / "b.json"
        assert main(["init", str(tree), "--out", str(a)]) == 0
        (tree / "extra.txt").write_text("x", encoding="utf-8")
        assert main(["init", str(tree), "--out", str(b)]) == 0
        capsys.readouterr()
        assert main(["diff", str(a), str(b)]) == 1
        diff = json.loads(capsys.readouterr().out)
        assert diff["added"] == ["extra.txt"]
