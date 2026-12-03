"""Tests for ScanPathPolicy."""

from __future__ import annotations

from pathlib import Path


def test_should_skip_dir(cbom):
    policy = cbom.ScanPathPolicy(())
    assert policy.should_skip_dir(".git")
    assert policy.should_skip_dir(".hidden")
    assert not policy.should_skip_dir("src")


def test_is_excluded_globs(cbom):
    policy = cbom.ScanPathPolicy(["**/testdata/**", "./vendor/*"])
    assert policy.is_excluded("src/testdata/a.pem")
    assert policy.is_excluded("./src/testdata/a.pem")
    assert not policy.is_excluded("src/keep.go")


def test_is_probably_text_suffixes(cbom, tmp_path: Path):
    policy = cbom.ScanPathPolicy(())
    png = tmp_path / "x.png"
    png.write_bytes(b"\x00\x01")
    assert not policy.is_probably_text(png)
    py = tmp_path / "x.py"
    py.write_text("print(1)\n", encoding="utf-8")
    assert policy.is_probably_text(py)
    docker = tmp_path / "Dockerfile"
    docker.write_text("FROM scratch\n", encoding="utf-8")
    assert policy.is_probably_text(docker)


def test_is_probably_text_probe(cbom, tmp_path: Path):
    policy = cbom.ScanPathPolicy(())
    odd = tmp_path / "notes"
    odd.write_text("plain", encoding="utf-8")
    assert policy.is_probably_text(odd)
    bad = tmp_path / "data"
    bad.write_bytes(b"\x00\xff")
    assert not policy.is_probably_text(bad)


def test_allows_exclude_skip_size(cbom, tmp_path: Path):
    keep = tmp_path / "keep.go"
    keep.write_text("package main\n", encoding="utf-8")
    skip_me = tmp_path / "out.json"
    skip_me.write_text("{}", encoding="utf-8")
    policy = cbom.ScanPathPolicy(
        ["**/skipme/**"],
        skip_paths={skip_me.resolve()},
    )
    assert policy.allows(keep, "keep.go")
    assert not policy.allows(keep, "skipme/x.go")
    assert not policy.allows(skip_me, "out.json")


def test_allows_oversized(cbom, tmp_path: Path, monkeypatch):
    path = tmp_path / "big.py"
    path.write_text("x = 1\n", encoding="utf-8")
    policy = cbom.ScanPathPolicy(())
    monkeypatch.setattr(cbom, "MAX_FILE_BYTES", 1)
    assert not policy.allows(path, "big.py")
