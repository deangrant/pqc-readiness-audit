"""Tests for CbomScanner orchestration."""

from __future__ import annotations

from pathlib import Path

import pytest


def test_scan_directory(cbom, tmp_path: Path, diagnostics):
    (tmp_path / "a.go").write_text(
        "rsa.GenerateKey(r, 2048)\n",
        encoding="utf-8",
    )
    scanner = cbom._build_scanner(
        excludes=(),
        skip_paths=set(),
        diagnostics=diagnostics,
    )
    findings = scanner.scan(tmp_path)
    assert findings
    assert findings[0].algorithm == "RSA"
    assert diagnostics.infos


def test_scan_file_read_error(cbom, tmp_path: Path, diagnostics, monkeypatch):
    path = tmp_path / "a.go"
    path.write_text("rsa.GenerateKey(r, 2048)\n", encoding="utf-8")
    scanner = cbom._build_scanner(
        excludes=(),
        skip_paths=set(),
        diagnostics=diagnostics,
    )

    def boom(*_args, **_kwargs):
        raise OSError("nope")

    monkeypatch.setattr(Path, "read_text", boom)
    assert scanner._scan_file(path, tmp_path) == []
    assert diagnostics.warns


def test_scan_file_outside_root(cbom, tmp_path: Path, diagnostics):
    other = tmp_path / "other"
    other.mkdir()
    path = other / "a.go"
    path.write_text("md5(x)\n", encoding="utf-8")
    root = tmp_path / "root"
    root.mkdir()
    scanner = cbom._build_scanner(
        excludes=(),
        skip_paths=set(),
        diagnostics=diagnostics,
        rules=(
            cbom.Rule(
                "MD5",
                "deprecated",
                "FIX NOW",
                cbom._compile(r"\bmd5\b"),
            ),
        ),
    )
    findings = scanner._scan_file(path, root)
    assert findings[0].path == str(path)


def test_fail_if_root_unreadable(cbom, tmp_path: Path, diagnostics):
    scanner = cbom._build_scanner(
        excludes=(),
        skip_paths=set(),
        diagnostics=diagnostics,
    )
    err = OSError(13, "Permission denied", str(tmp_path.resolve()))
    with pytest.raises(Exception, match="could not enumerate") as raised:
        scanner._fail_if_root_unreadable(tmp_path, [err])
    assert raised.value.code == 2


def test_fail_if_root_unreadable_skips_file_root(
    cbom,
    tmp_path: Path,
    diagnostics,
):
    path = tmp_path / "a.go"
    path.write_text("x\n", encoding="utf-8")
    scanner = cbom._build_scanner(
        excludes=(),
        skip_paths=set(),
        diagnostics=diagnostics,
    )
    err = OSError(13, "Permission denied", str(path))
    scanner._fail_if_root_unreadable(path, [err])


def test_error_targets_root_resolve_failure(cbom, tmp_path: Path, monkeypatch):
    root = tmp_path.resolve()
    err = OSError(13, "denied", "weird-name")

    def bad_resolve(self, *args, **kwargs):
        raise OSError("boom")

    monkeypatch.setattr(Path, "resolve", bad_resolve)
    assert cbom._error_targets_root(err, root)
