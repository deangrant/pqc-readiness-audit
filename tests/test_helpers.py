"""Tests for pure helper functions in cbom_scan."""

from __future__ import annotations

from pathlib import Path


def test_glob_double_star_slash(cbom):
    regex = cbom._glob_to_regex("**/testdata/**")
    assert regex.match("src/testdata/nested/key.pem")
    assert regex.match("testdata/a.pem")
    assert not regex.match("src/keep.go")


def test_glob_star_and_question(cbom):
    assert cbom._glob_to_regex("*.pem").match("key.pem")
    assert not cbom._glob_to_regex("*.pem").match("dir/key.pem")
    assert cbom._glob_to_regex("a?c").match("abc")
    assert not cbom._glob_to_regex("a?c").match("ac")


def test_glob_bare_double_star(cbom):
    regex = cbom._glob_to_regex("**")
    assert regex.match("anything/here")


def test_strip_dot_slash(cbom):
    assert cbom._strip_dot_slash("./foo") == "foo"
    assert cbom._strip_dot_slash(".env") == ".env"


def test_snippet_of_truncates(cbom):
    short = cbom._snippet_of("  a   b  ")
    assert short == "a b"
    long = "x" * 200
    out = cbom._snippet_of(long, limit=20)
    assert len(out) == 20
    assert out.endswith("…")


def test_same_file_identity(cbom, tmp_path: Path):
    path = tmp_path / "a.txt"
    path.write_text("hi", encoding="utf-8")
    assert cbom._same_file(path, path)
    other = tmp_path / "b.txt"
    other.write_text("hi", encoding="utf-8")
    assert not cbom._same_file(path, other)


def test_same_file_distinct_missing_paths(cbom, tmp_path: Path):
    left = tmp_path / "missing-a.txt"
    right = tmp_path / "missing-b.txt"
    assert not cbom._same_file(left, right)


def test_resolve_helpers(cbom, tmp_path: Path):
    path = tmp_path / "f.txt"
    path.write_text("x", encoding="utf-8")
    assert cbom._resolve_or_none(path) == path.resolve()
    assert cbom._resolve_path_or_cwd(path) == path.resolve()
    assert cbom._resolve_existing(path) == path.resolve()
    assert cbom._within_size_limit(path)
    assert not cbom._within_size_limit(tmp_path / "nope")


def test_known_text_name_and_probe(cbom, tmp_path: Path):
    assert cbom._known_text_name("Dockerfile")
    assert not cbom._known_text_name("random")
    text = tmp_path / "blob"
    text.write_bytes(b"hello")
    assert cbom._probe_text_bytes(text)
    binary = tmp_path / "bin"
    binary.write_bytes(b"a\x00b")
    assert not cbom._probe_text_bytes(binary)
    assert not cbom._probe_text_bytes(tmp_path / "missing")


def test_error_targets_root(cbom, tmp_path: Path):
    root = tmp_path.resolve()
    err = OSError(13, "Permission denied", str(root))
    assert cbom._error_targets_root(err, root)
    bare = OSError(13, "Permission denied")
    assert not cbom._error_targets_root(bare, root)
    other = OSError(13, "Permission denied", str(tmp_path / "child"))
    assert not cbom._error_targets_root(other, root)


def test_default_rules_catalog(cbom):
    rules = cbom.default_rules()
    names = {rule.algorithm for rule in rules}
    assert "MD5" in names
    assert "ML-KEM" in names
    assert "TLS<1.2" in names
