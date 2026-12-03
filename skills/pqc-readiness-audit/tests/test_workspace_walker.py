"""Tests for WorkspaceWalker."""

from __future__ import annotations

from pathlib import Path


def test_iter_file_root(cbom, tmp_path: Path, diagnostics):
    path = tmp_path / "a.go"
    path.write_text("rsa.GenerateKey(x, 2048)\n", encoding="utf-8")
    walker = cbom.WorkspaceWalker(cbom.ScanPathPolicy(()), diagnostics)
    paths = list(walker.iter_paths(path))
    assert paths == [path]


def test_iter_file_root_excluded(cbom, tmp_path: Path, diagnostics):
    path = tmp_path / "a.png"
    path.write_bytes(b"\x00\x01")
    walker = cbom.WorkspaceWalker(cbom.ScanPathPolicy(()), diagnostics)
    assert list(walker.iter_paths(path)) == []


def test_iter_dir_skips_hidden_and_excludes(
    cbom,
    tmp_path: Path,
    diagnostics,
):
    (tmp_path / "keep.go").write_text("package k\n", encoding="utf-8")
    nested = tmp_path / "src" / "testdata"
    nested.mkdir(parents=True)
    (nested / "key.pem").write_text(
        "-----BEGIN PRIVATE KEY-----\n",
        encoding="utf-8",
    )
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "config").write_text("x\n", encoding="utf-8")
    walker = cbom.WorkspaceWalker(
        cbom.ScanPathPolicy(["**/testdata/**"]),
        diagnostics,
    )
    rels = sorted(
        p.relative_to(tmp_path).as_posix()
        for p in walker.iter_paths(tmp_path)
    )
    assert rels == ["keep.go"]


def test_walk_error_recorded(cbom, tmp_path: Path, diagnostics):
    walker = cbom.WorkspaceWalker(cbom.ScanPathPolicy(()), diagnostics)
    err = OSError(13, "Permission denied", str(tmp_path))
    errors: list[OSError] = []
    walker._record_walk_error(errors, err)
    assert errors == [err]
    assert diagnostics.warns
    assert "Permission denied" in diagnostics.warns[0]
