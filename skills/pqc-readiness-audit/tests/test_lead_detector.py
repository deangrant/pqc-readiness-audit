"""Tests for LeadDetector and Rule matching."""

from __future__ import annotations


def test_rule_matches(cbom):
    rule = cbom.Rule(
        "MD5",
        "deprecated",
        "FIX NOW",
        cbom._compile(r"\bmd5\b"),
    )
    assert rule.matches("digest = md5(data)")
    assert not rule.matches("media5")


def test_detect_finds_and_dedups(cbom):
    rules = (
        cbom.Rule(
            "MD5",
            "deprecated",
            "FIX NOW",
            cbom._compile(r"\bmd5\b"),
        ),
        cbom.Rule(
            "RSA",
            "data_at_rest",
            "P0",
            cbom._compile(r"\brsa\.GenerateKey\b"),
        ),
    )
    detector = cbom.LeadDetector(rules)
    text = "md5(x)\nmd5(x)\nrsa.GenerateKey(r, 2048)\n"
    findings = detector.detect("a.go", text)
    algs = [(f.line, f.algorithm) for f in findings]
    assert algs == [(1, "MD5"), (2, "MD5"), (3, "RSA")]


def test_detect_dedups_same_alg_on_line(cbom):
    rules = (
        cbom.Rule(
            "MD5",
            "deprecated",
            "FIX NOW",
            cbom._compile(r"\bmd5\b"),
            note="one",
        ),
        cbom.Rule(
            "MD5",
            "deprecated",
            "FIX NOW",
            cbom._compile(r"MessageDigest"),
            note="two",
        ),
    )
    detector = cbom.LeadDetector(rules)
    findings = detector.detect("a.java", "md5 MessageDigest")
    assert len(findings) == 1
    assert findings[0].note == "one"


def test_default_rules_tls_lookbehind(cbom):
    detector = cbom.LeadDetector(cbom.default_rules())
    hits = detector.detect(
        "tls.go",
        'MinVersion: tls.VersionTLS10\n'
        'cfg.MinVersion = tls.VersionTLS12\n'
        'proto = "TLSv1.2"\n',
    )
    tls = [f for f in hits if f.algorithm == "TLS<1.2"]
    assert len(tls) == 1
    assert tls[0].line == 1
