#!/usr/bin/env python3
"""Scan a tree for cryptographic leads that feed a PQC readiness CBOM.

Read-only. Emits JSON to stdout (or --output). Diagnostics go to stderr.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

DEFAULT_LIMIT = 200
MAX_FILE_BYTES = 1_000_000

SKIP_DIR_NAMES = {
    ".git",
    ".hg",
    ".svn",
    ".tox",
    ".venv",
    "venv",
    "node_modules",
    "vendor",
    "dist",
    "build",
    "__pycache__",
    ".next",
    "target",
    "Pods",
}

SKIP_SUFFIXES = {
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".ico",
    ".pdf",
    ".zip",
    ".gz",
    ".tgz",
    ".bz2",
    ".xz",
    ".7z",
    ".woff",
    ".woff2",
    ".ttf",
    ".eot",
    ".mp3",
    ".mp4",
    ".mov",
    ".so",
    ".dylib",
    ".dll",
    ".exe",
    ".bin",
    ".o",
    ".a",
    ".class",
    ".jar",
    ".wasm",
    ".pyc",
    ".pyo",
    ".lock",
}

TEXT_FALLBACK_SUFFIXES = {
    ".py",
    ".go",
    ".rs",
    ".js",
    ".jsx",
    ".ts",
    ".tsx",
    ".java",
    ".kt",
    ".scala",
    ".rb",
    ".php",
    ".cs",
    ".c",
    ".cc",
    ".cpp",
    ".h",
    ".hpp",
    ".m",
    ".swift",
    ".sh",
    ".bash",
    ".zsh",
    ".ps1",
    ".yml",
    ".yaml",
    ".json",
    ".toml",
    ".ini",
    ".cfg",
    ".conf",
    ".tf",
    ".hcl",
    ".sql",
    ".md",
    ".txt",
    ".xml",
    ".pem",
    ".crt",
    ".cer",
    ".key",
    ".env",
    ".dockerfile",
    ".gradle",
    ".properties",
}

_REPORT_NOTES = (
    (
        "Treat every match as a lead. Confirm by reading "
        "surrounding code before promoting to a finding."
    ),
    (
        "suggested_tier is a starting hint; re-classify after "
        "context review."
    ),
)


@dataclass(frozen=True)
class Rule:
    """A regex detection rule that emits CBOM leads."""

    algorithm: str
    category: str
    suggested_tier: str
    pattern: re.Pattern[str]
    note: str = ""

    def matches(self, line: str) -> bool:
        """Return True if this rule matches ``line``."""
        # re.Pattern.search is a stdlib method; pylint may miss it on
        # parameterized Pattern[str].
        return self.pattern.search(line) is not None  # pylint: disable=no-member


@dataclass(frozen=True)
class Finding:
    """One scanner lead at a path and line.

    Attributes:
        path: Path relative to the scan root when possible. Serialized to
            JSON as the key ``file`` for schema compatibility.
    """

    path: str
    line: int
    algorithm: str
    category: str
    suggested_tier: str
    snippet: str
    note: str = ""


class Diagnostics(Protocol):
    """Narrow interface for user-facing scan diagnostics."""

    def info(self, message: str) -> None:
        """Emit a non-fatal status message."""

    def warn(self, message: str) -> None:
        """Emit a non-fatal warning."""

    def fatal(self, message: str, code: int = 2) -> None:
        """Emit an error and terminate the process."""


class PathEnumerator(Protocol):
    """Yields filesystem paths that should be scanned."""

    def iter_paths(
        self,
        root: Path,
        walk_errors: list[OSError] | None = None,
    ) -> Iterator[Path]:
        """Yield scannable file paths under ``root``."""


class ContentDetector(Protocol):
    """Detects cryptographic leads in file text."""

    def detect(self, relative_path: str, text: str) -> list[Finding]:
        """Return leads for ``text`` attributed to ``relative_path``."""


class StderrDiagnostics:
    """Diagnostics implementation that writes to stderr and exits."""

    def info(self, message: str) -> None:
        print(message, file=sys.stderr)

    def warn(self, message: str) -> None:
        print(f"Warning: {message}", file=sys.stderr)

    def fatal(self, message: str, code: int = 2) -> None:
        print(f"Error: {message}", file=sys.stderr)
        sys.exit(code)


def _compile(
    pattern: str,
    flags: int = re.IGNORECASE,
) -> re.Pattern[str]:
    """Compile a regex pattern with the given flags."""
    return re.compile(pattern, flags)


def default_rules() -> tuple[Rule, ...]:
    """Return the built-in CBOM detection rule catalog.

    New algorithms ship as additional ``Rule`` values here (or as an
    injected catalog) without changing detector orchestration.
    """
    return (
        # Deprecated / broken classical.
        Rule(
            "MD5",
            "deprecated",
            "FIX NOW",
            _compile(
                r"\bmd5\b|"
                r"MessageDigest\.getInstance\(\s*[\"']MD5",
            ),
        ),
        Rule(
            "SHA-1",
            "deprecated",
            "FIX NOW",
            _compile(
                r"\bsha-?1\b|"
                r"MessageDigest\.getInstance\(\s*[\"']SHA-?1",
            ),
        ),
        Rule(
            "TLS<1.2",
            "deprecated",
            "FIX NOW",
            # Lookbehind + (?![\.\d]) blocks TLSv1 inside VersionTLS12 /
            # TLSv1.2 / TLSv1.3.
            _compile(
                r"(?<![A-Za-z0-9_.])TLSv?1(?:\.0|\.1)?(?![\.\d])"
                r"|MinVersion\s*[:=]\s*tls\.VersionTLS1[01]\b",
            ),
        ),
        Rule(
            "InsecureSkipVerify",
            "deprecated",
            "FIX NOW",
            _compile(
                r"InsecureSkipVerify\s*:\s*true|"
                r"verify\s*=\s*False|"
                r"rejectUnauthorized\s*:\s*false",
            ),
        ),
        Rule(
            "RSA<2048",
            "deprecated",
            "FIX NOW",
            _compile(
                r"RSA[_-]?(?:512|1024)\b|"
                r"rsa\.GenerateKey\([^,]+,\s*(?:512|1024)\b|"
                r"key_size\s*=\s*(?:512|1024)\b|"
                r"bits?\s*[:=]\s*(?:512|1024)\b",
            ),
        ),
        # Classical public-key.
        Rule(
            "RSA",
            "data_at_rest",
            "P0",
            _compile(
                r"\bRSA[_-]?(?:2048|3072|4096)\b|"
                r"\brsa\.GenerateKey\b|"
                r"\bRSA\.[A-Za-z]|"
                r"\balgorithm\s*[:=]\s*[\"']RS(?:256|384|512)",
            ),
        ),
        Rule(
            "ECDSA/P-256",
            "auth",
            "P2",
            _compile(
                r"\bP-?256\b|"
                r"\bsecp256r1\b|"
                r"\bprime256v1\b|"
                r"\bECDSA\b|"
                r"\bES256\b",
            ),
        ),
        Rule(
            "X25519",
            "transport",
            "P2",
            _compile(r"\bX25519\b(?!MLKEM)|\bcurve25519\b"),
        ),
        Rule(
            "Ed25519",
            "auth",
            "P2",
            _compile(r"\bEd25519\b|\bEdDSA\b"),
        ),
        Rule(
            "secp256k1",
            "auth",
            "P2",
            _compile(r"\bsecp256k1\b|\bES256K\b"),
        ),
        Rule(
            "DH/DSA",
            "transport",
            "P0",
            _compile(
                r"\bDiffie[- ]?Hellman\b|"
                r"\bDHE?\b|"
                r"\bDSA\b(?!\s*-)|"
                r"GenerateKeyPair\(\s*[\"']DH",
            ),
        ),
        # JWT algorithms.
        Rule(
            "JWT-RS",
            "auth",
            "P2",
            _compile(
                r"[\"']RS(?:256|384|512)[\"']|"
                r"algorithm\s*[:=]\s*[\"']RS(?:256|384|512)",
            ),
        ),
        Rule(
            "JWT-ES",
            "auth",
            "P2",
            _compile(
                r"[\"']ES(?:256|384|512)[\"']|"
                r"algorithm\s*[:=]\s*[\"']ES(?:256|384|512)",
            ),
        ),
        Rule(
            "JWT-EdDSA",
            "auth",
            "P2",
            _compile(
                r"[\"']EdDSA[\"']|"
                r"algorithm\s*[:=]\s*[\"']EdDSA",
            ),
        ),
        Rule(
            "JWT-HS",
            "auth",
            "NO KNOWN PQ EXPOSURE",
            _compile(
                r"[\"']HS(?:256|384|512)[\"']|"
                r"algorithm\s*[:=]\s*[\"']HS(?:256|384|512)",
            ),
        ),
        # PEM material.
        Rule(
            "PEM-private-key",
            "data_at_rest",
            "P0",
            _compile(
                r"-----BEGIN (?:RSA |EC |OPENSSH |"
                r"ENCRYPTED )?PRIVATE KEY-----",
            ),
        ),
        Rule(
            "PEM-certificate",
            "transport",
            "P2",
            _compile(r"-----BEGIN CERTIFICATE-----"),
        ),
        # KMS / cloud key specs.
        Rule(
            "KMS-RSA",
            "data_at_rest",
            "P0",
            _compile(
                r"\bRSA_(?:2048|3072|4096)\b|"
                r"\bASYMMETRIC_DECRYPT\b|"
                r"\bRSAES_OAEP",
            ),
        ),
        Rule(
            "KMS-ECC",
            "data_at_rest",
            "P0",
            _compile(
                r"\bECC_NIST_P(?:256|384|521)\b|"
                r"\bECDSA_SHA_",
            ),
        ),
        Rule(
            "KMS-symmetric",
            "data_at_rest",
            "NO KNOWN PQ EXPOSURE",
            _compile(
                r"\bSYMMETRIC_DEFAULT\b|"
                r"\bAES_256\b|"
                r"\baws/kms\b.*SYMMETRIC",
            ),
        ),
        # Agility / size constraints.
        Rule(
            "VARCHAR-255-near-crypto",
            "agility",
            "P1",
            _compile(
                r"(?i)(?:key|sig(?:nature)?|token|"
                r"cert(?:ificate)?|jwt|secret|"
                r"public_key|private_key)[^\n]{0,80}"
                r"VARCHAR\s*\(\s*255\s*\)|"
                r"VARCHAR\s*\(\s*255\s*\)[^\n]{0,80}"
                r"(?:key|sig(?:nature)?|token|cert|jwt)",
            ),
        ),
        Rule(
            "hardcoded-alg",
            "agility",
            "P1",
            _compile(
                r"(?i)(?:alg|algorithm)\s*[:=]\s*[\"']"
                r"(?:RS256|ES256|EdDSA|PS256)[\"']",
            ),
        ),
        # Positive PQC evidence.
        Rule(
            "ML-KEM",
            "transport",
            "NO KNOWN PQ EXPOSURE",
            _compile(
                r"\bML-?KEM(?:-?(?:512|768|1024))?\b|"
                r"\bX25519MLKEM768\b|"
                r"\bmlkem768x25519\b",
            ),
            "PQC KEM present — verify negotiation on every hop",
        ),
        Rule(
            "ML-DSA",
            "auth",
            "NO KNOWN PQ EXPOSURE",
            _compile(
                r"\bML-?DSA(?:-?(?:44|65|87))?\b|"
                r"\bDilithium\b",
            ),
            "PQC signature present — confirm production use",
        ),
        Rule(
            "SLH-DSA",
            "auth",
            "NO KNOWN PQ EXPOSURE",
            _compile(r"\bSLH-?DSA\b|\bSPHINCS\+?\b"),
            "PQC hash-based signature present",
        ),
    )


def _glob_token(pattern: str, index: int) -> tuple[str, int]:
    """Return the next glob-to-regex token and advanced index."""
    if pattern.startswith("**/", index):
        return "(?:.+/)?", index + 3
    if pattern.startswith("**", index):
        return ".*", index + 2
    if pattern[index] == "*":
        return "[^/]*", index + 1
    if pattern[index] == "?":
        return "[^/]", index + 1
    return re.escape(pattern[index]), index + 1


def _glob_to_regex(pattern: str) -> re.Pattern[str]:
    """Translate a glob with ``**`` segments into a full-match regex.

    Uses a custom matcher so recursive ``**/…/**`` excludes work across
    nested paths (for example ``src/testdata/nested/key.pem``). pathlib
    ``match`` is not sufficient for those patterns.

    Args:
        pattern: Glob pattern using ``*``, ``?``, and ``**``.

    Returns:
        Compiled regex that matches the entire relative path.
    """
    parts: list[str] = ["^"]
    index = 0
    while index < len(pattern):
        piece, index = _glob_token(pattern, index)
        parts.append(piece)
    parts.append("$")
    return re.compile("".join(parts))


def _strip_dot_slash(value: str) -> str:
    """Remove a literal ``./`` prefix; keep dots on names like ``.env``."""
    if value.startswith("./"):
        return value[2:]
    return value


def _snippet_of(line: str, limit: int = 160) -> str:
    """Collapse whitespace and truncate a source line for JSON output."""
    cleaned = " ".join(line.strip().split())
    if len(cleaned) <= limit:
        return cleaned
    return cleaned[: limit - 1] + "…"


def _try_resolve(
    path: Path,
    *,
    catch_runtime: bool = True,
) -> Path | None:
    """Resolve ``path``; return None on allowed resolve errors.

    When ``catch_runtime`` is True, symlink loops (``RuntimeError``) are
    treated like filesystem errors. Callers that must only swallow
    ``OSError`` pass ``catch_runtime=False``.
    """
    errors: tuple[type[BaseException], ...] = (
        (OSError, RuntimeError) if catch_runtime else (OSError,)
    )
    try:
        return path.resolve()
    except errors:
        return None


def _resolved_paths_match(left: Path, right: Path) -> bool:
    """Return True when resolved paths are equal; False on resolve errors."""
    left_resolved = _try_resolve(left)
    right_resolved = _try_resolve(right)
    return (
        left_resolved is not None
        and right_resolved is not None
        and left_resolved == right_resolved
    )


def _inode_identity_match(left: Path, right: Path) -> bool:
    """Return True when both paths share device and inode."""
    try:
        left_stat = left.stat()
        right_stat = right.stat()
    except OSError:
        return False
    return (
        left_stat.st_ino,
        left_stat.st_dev,
    ) == (
        right_stat.st_ino,
        right_stat.st_dev,
    )


def _same_file(left: Path, right: Path) -> bool:
    """Return True if both paths name the same file.

    Compares resolved paths first, then inode identity for hard links.
    """
    if _resolved_paths_match(left, right):
        return True
    return _inode_identity_match(left, right)


def _resolve_or_none(path: Path) -> Path | None:
    """Resolve ``path`` or return None on filesystem / loop errors."""
    return _try_resolve(path)


def _within_size_limit(path: Path) -> bool:
    """Return True when ``path`` exists and is at most ``MAX_FILE_BYTES``."""
    try:
        return path.stat().st_size <= MAX_FILE_BYTES
    except OSError:
        return False


def _known_text_name(name: str) -> bool:
    """Return True for well-known extensionless text filenames."""
    return name.lower() in {
        "dockerfile",
        "makefile",
        "jenkinsfile",
        "vagrantfile",
    }


def _probe_text_bytes(path: Path) -> bool:
    """Return True when a byte sample of ``path`` looks like text."""
    try:
        with path.open("rb") as handle:
            sample = handle.read(8192)
        return b"\x00" not in sample
    except OSError:
        return False


def _resolve_path_or_cwd(path: Path) -> Path:
    """Resolve ``path``, falling back to cwd-join on failure."""
    resolved = _try_resolve(path, catch_runtime=False)
    if resolved is not None:
        return resolved
    return (Path.cwd() / path).resolve()


def _resolve_existing(path: Path) -> Path:
    """Resolve ``path`` or return it unchanged on failure."""
    resolved = _try_resolve(path, catch_runtime=False)
    return path if resolved is None else resolved


class ScanPathPolicy:
    """Decides which filesystem paths are eligible for scanning."""

    def __init__(
        self,
        excludes: Sequence[str],
        skip_paths: set[Path] | None = None,
    ) -> None:
        """Create a path policy.

        Args:
            excludes: Glob patterns relative to the scan root.
            skip_paths: Resolved paths to omit (for example --output).
        """
        self._excludes = tuple(excludes)
        self._skip_resolved = (
            set(skip_paths) if skip_paths is not None else set()
        )

    def should_skip_dir(self, name: str) -> bool:
        """Return True if a directory name should be skipped."""
        return name in SKIP_DIR_NAMES or name.startswith(".")

    def is_excluded(self, rel: str) -> bool:
        """Return True if a relative path matches an exclude glob."""
        rel = _strip_dot_slash(rel)
        for pattern in self._excludes:
            normalized = _strip_dot_slash(pattern)
            if _glob_to_regex(normalized).match(rel):
                return True
        return False

    def is_probably_text(self, path: Path) -> bool:
        """Return True if ``path`` looks like a scannable text file."""
        suffix = path.suffix.lower()
        if suffix in SKIP_SUFFIXES:
            return False
        if suffix in TEXT_FALLBACK_SUFFIXES or _known_text_name(path.name):
            return True
        return _probe_text_bytes(path)

    def allows(self, path: Path, rel: str) -> bool:
        """Return True if ``path`` should be opened and scanned.

        Exclusions run before ``resolve()`` so excluded symlink loops
        never abort the scan.
        """
        if self.is_excluded(rel):
            return False
        resolved = _resolve_or_none(path)
        if resolved is None or resolved in self._skip_resolved:
            return False
        if not _within_size_limit(path):
            return False
        return self.is_probably_text(path)


class WorkspaceWalker:
    """Enumerates scannable text files under a workspace root."""

    def __init__(
        self,
        policy: ScanPathPolicy,
        diagnostics: Diagnostics,
    ) -> None:
        """Create a walker.

        Args:
            policy: Path eligibility rules.
            diagnostics: Sink for enumeration warnings.
        """
        self._policy = policy
        self._diagnostics = diagnostics

    def iter_paths(
        self,
        root: Path,
        walk_errors: list[OSError] | None = None,
    ) -> Iterator[Path]:
        """Yield scannable file paths under ``root``."""
        errors = walk_errors if walk_errors is not None else []
        if root.is_file():
            yield from self._iter_file_root(root)
            return
        yield from self._iter_dir_root(root, errors)

    def _iter_file_root(self, root: Path) -> Iterator[Path]:
        """Yield ``root`` when a single-file scan is allowed."""
        if self._policy.allows(root, root.name):
            yield root

    def _record_walk_error(
        self,
        errors: list[OSError],
        err: OSError,
    ) -> None:
        """Append a walk error and emit a warning."""
        errors.append(err)
        name = getattr(err, "filename", None) or "?"
        detail = err.strerror or str(err)
        self._diagnostics.warn(
            f"could not enumerate '{name}': {detail}",
        )

    def _iter_dir_files(
        self,
        root: Path,
        current: Path,
        filenames: Sequence[str],
    ) -> Iterator[Path]:
        """Yield allowed files from one walk directory."""
        for name in filenames:
            path = current / name
            rel = path.relative_to(root).as_posix()
            if self._policy.allows(path, rel):
                yield path

    def _iter_dir_root(
        self,
        root: Path,
        errors: list[OSError],
    ) -> Iterator[Path]:
        """Walk ``root`` and yield allowed text files."""

        def onerror(err: OSError) -> None:
            self._record_walk_error(errors, err)

        for dirpath, dirnames, filenames in os.walk(
            root,
            onerror=onerror,
        ):
            dirnames[:] = [
                name
                for name in dirnames
                if not self._policy.should_skip_dir(name)
            ]
            yield from self._iter_dir_files(
                root,
                Path(dirpath),
                filenames,
            )


class LeadDetector:
    """Applies injected detection rules to file text."""

    def __init__(self, rules: Sequence[Rule]) -> None:
        """Create a detector.

        Args:
            rules: Detection catalog to apply (OCP extension point).
        """
        self._rules = tuple(rules)

    def detect(self, relative_path: str, text: str) -> list[Finding]:
        """Return leads for ``text`` attributed to ``relative_path``."""
        findings: list[Finding] = []
        seen_on_line: set[tuple[int, str]] = set()
        for line_no, line in enumerate(text.splitlines(), start=1):
            self._match_line(
                relative_path,
                line_no,
                line,
                findings,
                seen_on_line,
            )
        return findings

    def _match_line(
        self,
        relative_path: str,
        line_no: int,
        line: str,
        findings: list[Finding],
        seen_on_line: set[tuple[int, str]],
    ) -> None:
        """Append deduplicated rule hits for one source line."""
        for rule in self._rules:
            if not rule.matches(line):
                continue
            key = (line_no, rule.algorithm)
            if key in seen_on_line:
                continue
            seen_on_line.add(key)
            findings.append(
                Finding(
                    path=relative_path,
                    line=line_no,
                    algorithm=rule.algorithm,
                    category=rule.category,
                    suggested_tier=rule.suggested_tier,
                    snippet=_snippet_of(line),
                    note=rule.note,
                ),
            )


class JsonReportEncoder:
    """Encodes scan results into the public JSON report schema."""

    def summarize(
        self,
        findings: Sequence[Finding],
    ) -> dict[str, object]:
        """Aggregate counts by algorithm and suggested tier."""
        by_algorithm: dict[str, int] = {}
        by_tier: dict[str, int] = {}
        for finding in findings:
            by_algorithm[finding.algorithm] = (
                by_algorithm.get(finding.algorithm, 0) + 1
            )
            by_tier[finding.suggested_tier] = (
                by_tier.get(finding.suggested_tier, 0) + 1
            )
        return {
            "total": len(findings),
            "by_algorithm": dict(sorted(by_algorithm.items())),
            "by_tier": dict(sorted(by_tier.items())),
        }

    def finding_to_dict(
        self,
        finding: Finding,
    ) -> dict[str, object]:
        """Serialize a Finding using the public ``file`` key."""
        return {
            "file": finding.path,
            "line": finding.line,
            "algorithm": finding.algorithm,
            "category": finding.category,
            "suggested_tier": finding.suggested_tier,
            "snippet": finding.snippet,
            "note": finding.note,
        }

    def encode_payload(
        self,
        *,
        root: Path,
        offset: int,
        limit: int,
        all_findings: Sequence[Finding],
        window: Sequence[Finding],
    ) -> str:
        """Build the JSON report document as a string with trailing newline."""
        payload = {
            "root": str(root),
            "offset": offset,
            "limit": limit,
            "returned": len(window),
            "total_matches": len(all_findings),
            "summary": self.summarize(window),
            "findings": [
                self.finding_to_dict(finding) for finding in window
            ],
            "notes": list(_REPORT_NOTES),
        }
        return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"


class CbomScanner:
    """Orchestrates workspace enumeration and lead detection."""

    def __init__(
        self,
        enumerator: PathEnumerator,
        detector: ContentDetector,
        diagnostics: Diagnostics,
    ) -> None:
        """Create a scanner.

        Args:
            enumerator: Supplies candidate files.
            detector: Detects leads in file contents.
            diagnostics: Sink for progress and fatal walk failures.
        """
        self._enumerator = enumerator
        self._detector = detector
        self._diagnostics = diagnostics

    def scan(self, root: Path) -> list[Finding]:
        """Scan ``root`` and return all leads sorted by path and line."""
        all_findings: list[Finding] = []
        file_count = 0
        scan_root = root if root.is_dir() else root.parent
        walk_errors: list[OSError] = []

        for path in self._enumerator.iter_paths(
            root,
            walk_errors=walk_errors,
        ):
            file_count += 1
            all_findings.extend(self._scan_file(path, scan_root))

        self._fail_if_root_unreadable(root, walk_errors)
        self._diagnostics.info(
            f"Scanned {file_count} file(s); "
            f"{len(all_findings)} lead(s).",
        )
        all_findings.sort(
            key=lambda finding: (
                finding.path,
                finding.line,
                finding.algorithm,
            ),
        )
        return all_findings

    def _scan_file(self, path: Path, root: Path) -> list[Finding]:
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            self._diagnostics.warn(f"skipped '{path}': {exc}")
            return []

        try:
            rel = path.relative_to(root).as_posix()
        except ValueError:
            rel = str(path)
        return self._detector.detect(rel, text)

    def _fail_if_root_unreadable(
        self,
        root: Path,
        walk_errors: Sequence[OSError],
    ) -> None:
        if not root.is_dir():
            return
        root_resolved = _resolve_existing(root)
        for err in walk_errors:
            if _error_targets_root(err, root_resolved):
                self._diagnostics.fatal(
                    f"could not enumerate scan root '{root}'. "
                    "Check that the directory exists and is "
                    "readable.",
                )


def _error_targets_root(err: OSError, root_resolved: Path) -> bool:
    """Return True when a walk error names the scan root."""
    name = getattr(err, "filename", None)
    if name is None:
        return False
    try:
        return Path(name).resolve() == root_resolved
    except OSError:
        return True


def _build_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser for the scanner."""
    parser = argparse.ArgumentParser(
        prog="cbom_scan.py",
        description=(
            "Scan a directory for cryptographic leads that feed a "
            "post-quantum readiness CBOM. Read-only. Writes JSON "
            "findings to stdout by default."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""\
examples:
  python3 scripts/cbom_scan.py .
  python3 scripts/cbom_scan.py /path/to/repo --output cbom-leads.json
  python3 scripts/cbom_scan.py . --limit 50 --offset 50
  python3 scripts/cbom_scan.py . --exclude '**/testdata/**'

exit codes:
  0  scan completed
  2  path was not found, or an argument failed validation
""",
    )
    parser.add_argument(
        "path",
        nargs="?",
        default=".",
        help="Directory or file to scan (default: current directory)",
    )
    parser.add_argument(
        "--output",
        "-o",
        metavar="FILE",
        help="Write JSON to FILE instead of stdout",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=DEFAULT_LIMIT,
        metavar="N",
        help=f"Maximum findings to return (default: {DEFAULT_LIMIT})",
    )
    parser.add_argument(
        "--offset",
        type=int,
        default=0,
        metavar="N",
        help=(
            "Skip the first N findings before applying --limit "
            "(default: 0)"
        ),
    )
    parser.add_argument(
        "--exclude",
        action="append",
        default=None,
        metavar="GLOB",
        help="Glob relative to the scan root to exclude (repeatable)",
    )
    return parser


def _validate_args(
    args: argparse.Namespace,
    diagnostics: Diagnostics,
) -> Path:
    """Validate CLI args and return the resolved scan root."""
    if args.limit < 0:
        diagnostics.fatal(
            f"--limit must be >= 0. Received: {args.limit}",
        )
    if args.offset < 0:
        diagnostics.fatal(
            f"--offset must be >= 0. Received: {args.offset}",
        )
    root = Path(args.path).expanduser().resolve()
    if not root.exists():
        diagnostics.fatal(
            f"path '{args.path}' was not found. "
            f"Pass an existing directory or file, for example: "
            f"python3 scripts/cbom_scan.py .",
        )
    return root


def _output_aliases_input(
    root: Path,
    out_path: Path,
    out_resolved: Path,
) -> bool:
    """Return True when --output names the same file as the scan input."""
    if out_resolved == _resolve_existing(root):
        return True
    return (
        root.is_file()
        and out_path.exists()
        and _same_file(root, out_path)
    )


def _resolve_output_path(
    root: Path,
    output: str,
    diagnostics: Diagnostics,
) -> tuple[Path, Path]:
    """Resolve --output and reject aliases of the scan input.

    Returns:
        Tuple of (output path, resolved output path).
    """
    out_path = Path(output).expanduser()
    out_resolved = _resolve_path_or_cwd(out_path)
    if _output_aliases_input(root, out_path, out_resolved):
        diagnostics.fatal(
            f"--output '{out_path}' refers to the same file as "
            f"the scan input '{root}'. Pass a different report "
            f"path, for example: python3 scripts/cbom_scan.py "
            f"{root} --output cbom-leads.json",
        )
    return out_path, out_resolved


def _build_scanner(
    *,
    excludes: Sequence[str],
    skip_paths: set[Path],
    diagnostics: Diagnostics,
    rules: Sequence[Rule] | None = None,
) -> CbomScanner:
    """Compose the default scanner graph (composition root helper)."""
    policy = ScanPathPolicy(excludes, skip_paths=skip_paths)
    walker = WorkspaceWalker(policy, diagnostics)
    catalog = rules if rules is not None else default_rules()
    detector = LeadDetector(catalog)
    return CbomScanner(walker, detector, diagnostics)


def _require_python_313(diagnostics: Diagnostics) -> None:
    """Abort when the interpreter is older than Python 3.13."""
    if sys.version_info < (3, 13):
        diagnostics.fatal(
            f"Python 3.13+ is required. "
            f"Running: {sys.version.split()[0]}. "
            "Install Python 3.13 or newer, then re-run the scanner.",
        )


def _prepare_output(
    args: argparse.Namespace,
    root: Path,
    diagnostics: Diagnostics,
) -> tuple[Path | None, set[Path]]:
    """Resolve optional --output and the set of paths to skip while scanning."""
    skip_paths: set[Path] = set()
    if not args.output:
        return None, skip_paths
    out_path, out_resolved = _resolve_output_path(
        root,
        args.output,
        diagnostics,
    )
    skip_paths.add(out_resolved)
    return out_path, skip_paths


def _emit_report(
    out_path: Path | None,
    text: str,
    window_len: int,
    diagnostics: Diagnostics,
) -> None:
    """Write the JSON report to ``out_path`` or stdout."""
    if out_path is None:
        sys.stdout.write(text)
        return
    try:
        out_path.write_text(text, encoding="utf-8")
    except OSError as exc:
        diagnostics.fatal(
            f"could not write '{out_path}': {exc}. Check the "
            "path exists and is writable.",
        )
    diagnostics.info(f"Wrote {window_len} lead(s) to {out_path}")


def main(argv: Sequence[str] | None = None) -> int:
    """Run the CBOM lead scanner.

    Args:
        argv: Optional argument vector; defaults to ``sys.argv[1:]``.

    Returns:
        Process exit code (0 on success).
    """
    diagnostics: Diagnostics = StderrDiagnostics()
    _require_python_313(diagnostics)
    parser = _build_parser()
    args = parser.parse_args(argv)
    root = _validate_args(args, diagnostics)
    excludes = tuple(args.exclude or ())
    out_path, skip_paths = _prepare_output(args, root, diagnostics)
    scanner = _build_scanner(
        excludes=excludes,
        skip_paths=skip_paths,
        diagnostics=diagnostics,
    )
    findings = scanner.scan(root)
    window = findings[args.offset : args.offset + args.limit]
    text = JsonReportEncoder().encode_payload(
        root=root,
        offset=args.offset,
        limit=args.limit,
        all_findings=findings,
        window=window,
    )
    _emit_report(out_path, text, len(window), diagnostics)
    return 0


if __name__ == "__main__":
    sys.exit(main())
