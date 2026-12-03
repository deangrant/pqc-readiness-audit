"""Tests for CLI helpers and main()."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import pytest


def test_validate_args_ok(cbom, tmp_path: Path, diagnostics):
    args = argparse.Namespace(path=str(tmp_path), limit=10, offset=0)
    assert cbom._validate_args(args, diagnostics) == tmp_path.resolve()


@pytest.mark.parametrize(
    ("limit", "offset"),
    [(-1, 0), (0, -1)],
)
def test_validate_args_negative(cbom, tmp_path: Path, diagnostics, limit, offset):
    args = argparse.Namespace(
        path=str(tmp_path),
        limit=limit,
        offset=offset,
    )
    with pytest.raises(Exception, match="must be >= 0"):
        cbom._validate_args(args, diagnostics)


def test_validate_args_missing_path(cbom, diagnostics):
    args = argparse.Namespace(
        path="/no/such/path/cbom-scan-missing",
        limit=1,
        offset=0,
    )
    with pytest.raises(Exception, match="was not found"):
        cbom._validate_args(args, diagnostics)


def test_resolve_output_collision(cbom, tmp_path: Path, diagnostics):
    path = tmp_path / "a.go"
    path.write_text("x\n", encoding="utf-8")
    with pytest.raises(Exception, match="same file"):
        cbom._resolve_output_path(path, str(path), diagnostics)


def test_resolve_output_ok(cbom, tmp_path: Path, diagnostics):
    src = tmp_path / "a.go"
    src.write_text("x\n", encoding="utf-8")
    out = tmp_path / "out.json"
    got_path, got_resolved = cbom._resolve_output_path(
        src,
        str(out),
        diagnostics,
    )
    assert got_path == out
    assert got_resolved == out.resolve()


def test_prepare_output_none(cbom, tmp_path: Path, diagnostics):
    args = argparse.Namespace(output=None)
    out_path, skip = cbom._prepare_output(args, tmp_path, diagnostics)
    assert out_path is None
    assert skip == set()


def test_prepare_output_with_file(cbom, tmp_path: Path, diagnostics):
    args = argparse.Namespace(output=str(tmp_path / "out.json"))
    out_path, skip = cbom._prepare_output(args, tmp_path, diagnostics)
    assert out_path == tmp_path / "out.json"
    assert (tmp_path / "out.json").resolve() in skip


def test_emit_report_stdout(cbom, diagnostics, capsys):
    cbom._emit_report(None, '{"ok": true}\n', 0, diagnostics)
    assert '{"ok": true}' in capsys.readouterr().out


def test_emit_report_file(cbom, tmp_path: Path, diagnostics):
    out = tmp_path / "out.json"
    cbom._emit_report(out, '{"ok": true}\n', 1, diagnostics)
    assert out.read_text(encoding="utf-8") == '{"ok": true}\n'
    assert diagnostics.infos


def test_emit_report_write_failure(cbom, tmp_path: Path, diagnostics, monkeypatch):
    out = tmp_path / "out.json"

    def boom(*_args, **_kwargs):
        raise OSError("denied")

    monkeypatch.setattr(Path, "write_text", boom)
    with pytest.raises(Exception, match="could not write"):
        cbom._emit_report(out, "{}\n", 0, diagnostics)


def test_require_python_313_ok(cbom, diagnostics):
    cbom._require_python_313(diagnostics)


def test_main_stdout(cbom, tmp_path: Path, capsys, monkeypatch):
    (tmp_path / "a.go").write_text(
        "rsa.GenerateKey(r, 2048)\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(cbom.sys, "version_info", (3, 14, 0))
    code = cbom.main([str(tmp_path), "--limit", "10"])
    assert code == 0
    data = json.loads(capsys.readouterr().out)
    assert data["findings"]
    assert data["findings"][0]["file"] == "a.go"


def test_main_output_file(cbom, tmp_path: Path, monkeypatch):
    (tmp_path / "a.go").write_text(
        "md5(data)\n",
        encoding="utf-8",
    )
    out = tmp_path / "leads.json"
    monkeypatch.setattr(cbom.sys, "version_info", (3, 14, 0))
    code = cbom.main([str(tmp_path), "--output", str(out)])
    assert code == 0
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["findings"][0]["algorithm"] == "MD5"


def test_stderr_diagnostics(cbom, capsys):
    diag = cbom.StderrDiagnostics()
    diag.info("hello")
    diag.warn("careful")
    err = capsys.readouterr().err
    assert "hello" in err
    assert "Warning: careful" in err
    with pytest.raises(SystemExit) as raised:
        diag.fatal("boom", code=2)
    assert raised.value.code == 2


def test_build_parser_smoke(cbom):
    parser = cbom._build_parser()
    args = parser.parse_args([".", "--limit", "5", "--exclude", "a/**"])
    assert args.limit == 5
    assert args.exclude == ["a/**"]
