"""Tests for JsonReportEncoder."""

from __future__ import annotations

import json
from pathlib import Path


def _finding(cbom, **overrides):
    base = {
        "path": "a.go",
        "line": 1,
        "algorithm": "RSA",
        "category": "data_at_rest",
        "suggested_tier": "P0",
        "snippet": "rsa.GenerateKey",
        "note": "",
    }
    base.update(overrides)
    return cbom.Finding(**base)


def test_summarize_and_finding_to_dict(cbom):
    encoder = cbom.JsonReportEncoder()
    findings = [
        _finding(cbom),
        _finding(cbom, algorithm="MD5", suggested_tier="FIX NOW", line=2),
        _finding(cbom, line=3),
    ]
    summary = encoder.summarize(findings)
    assert summary["total"] == 3
    assert summary["by_algorithm"] == {"MD5": 1, "RSA": 2}
    assert summary["by_tier"] == {"FIX NOW": 1, "P0": 2}
    payload = encoder.finding_to_dict(findings[0])
    assert payload["file"] == "a.go"
    assert "path" not in payload


def test_encode_payload(cbom, tmp_path: Path):
    encoder = cbom.JsonReportEncoder()
    findings = [_finding(cbom)]
    text = encoder.encode_payload(
        root=tmp_path,
        offset=0,
        limit=10,
        all_findings=findings,
        window=findings,
    )
    assert text.endswith("\n")
    data = json.loads(text)
    assert data["returned"] == 1
    assert data["total_matches"] == 1
    assert data["findings"][0]["file"] == "a.go"
    assert len(data["notes"]) == 2
