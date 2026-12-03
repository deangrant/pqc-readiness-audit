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
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterator, List, Optional, Pattern, Sequence, Tuple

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


@dataclass(frozen=True)
class Rule:
    algorithm: str
    category: str
    suggested_tier: str
    pattern: Pattern[str]
    note: str = ""


@dataclass
class Finding:
    file: str
    line: int
    algorithm: str
    category: str
    suggested_tier: str
    snippet: str
    note: str = ""


def _compile(pattern: str, flags: int = re.IGNORECASE) -> Pattern[str]:
    return re.compile(pattern, flags)


RULES: Sequence[Rule] = (
    # Deprecated / broken classical
    Rule("MD5", "deprecated", "FIX NOW", _compile(r"\bmd5\b|MessageDigest\.getInstance\(\s*[\"']MD5")),
    Rule("SHA-1", "deprecated", "FIX NOW", _compile(r"\bsha-?1\b|MessageDigest\.getInstance\(\s*[\"']SHA-?1")),
    Rule(
        "TLS<1.2",
        "deprecated",
        "FIX NOW",
        # Lookbehind + (?![\.\d]) blocks TLSv1 inside VersionTLS12 / TLSv1.2 / TLSv1.3.
        _compile(
            r"(?<![A-Za-z0-9_.])TLSv?1(?:\.0|\.1)?(?![\.\d])"
            r"|MinVersion\s*[:=]\s*tls\.VersionTLS1[01]\b"
        ),
    ),
    Rule("InsecureSkipVerify", "deprecated", "FIX NOW", _compile(r"InsecureSkipVerify\s*:\s*true|verify\s*=\s*False|rejectUnauthorized\s*:\s*false")),
    Rule("RSA<2048", "deprecated", "FIX NOW", _compile(r"RSA[_-]?(?:512|1024)\b|rsa\.GenerateKey\([^,]+,\s*(?:512|1024)\b|key_size\s*=\s*(?:512|1024)\b|bits?\s*[:=]\s*(?:512|1024)\b")),
    # Classical public-key
    Rule("RSA", "data_at_rest", "P0", _compile(r"\bRSA[_-]?(?:2048|3072|4096)\b|\brsa\.GenerateKey\b|\bRSA\.[A-Za-z]|\balgorithm\s*[:=]\s*[\"']RS(?:256|384|512)")),
    Rule("ECDSA/P-256", "auth", "P2", _compile(r"\bP-?256\b|\bsecp256r1\b|\bprime256v1\b|\bECDSA\b|\bES256\b")),
    Rule("X25519", "transport", "P2", _compile(r"\bX25519\b(?!MLKEM)|\bcurve25519\b")),
    Rule("Ed25519", "auth", "P2", _compile(r"\bEd25519\b|\bEdDSA\b")),
    Rule("secp256k1", "auth", "P2", _compile(r"\bsecp256k1\b|\bES256K\b")),
    Rule("DH/DSA", "transport", "P0", _compile(r"\bDiffie[- ]?Hellman\b|\bDHE?\b|\bDSA\b(?!\s*-)|GenerateKeyPair\(\s*[\"']DH")),
    # JWT algorithms
    Rule("JWT-RS", "auth", "P2", _compile(r"[\"']RS(?:256|384|512)[\"']|algorithm\s*[:=]\s*[\"']RS(?:256|384|512)")),
    Rule("JWT-ES", "auth", "P2", _compile(r"[\"']ES(?:256|384|512)[\"']|algorithm\s*[:=]\s*[\"']ES(?:256|384|512)")),
    Rule("JWT-EdDSA", "auth", "P2", _compile(r"[\"']EdDSA[\"']|algorithm\s*[:=]\s*[\"']EdDSA")),
    Rule("JWT-HS", "auth", "NO KNOWN PQ EXPOSURE", _compile(r"[\"']HS(?:256|384|512)[\"']|algorithm\s*[:=]\s*[\"']HS(?:256|384|512)")),
    # PEM material
    Rule("PEM-private-key", "data_at_rest", "P0", _compile(r"-----BEGIN (?:RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----")),
    Rule("PEM-certificate", "transport", "P2", _compile(r"-----BEGIN CERTIFICATE-----")),
    # KMS / cloud key specs
    Rule("KMS-RSA", "data_at_rest", "P0", _compile(r"\bRSA_(?:2048|3072|4096)\b|\bASYMMETRIC_DECRYPT\b|\bRSAES_OAEP")),
    Rule("KMS-ECC", "data_at_rest", "P0", _compile(r"\bECC_NIST_P(?:256|384|521)\b|\bECDSA_SHA_")),
    Rule("KMS-symmetric", "data_at_rest", "NO KNOWN PQ EXPOSURE", _compile(r"\bSYMMETRIC_DEFAULT\b|\bAES_256\b|\baws/kms\b.*SYMMETRIC")),
    # Agility / size constraints
    Rule("VARCHAR-255-near-crypto", "agility", "P1", _compile(r"(?i)(?:key|sig(?:nature)?|token|cert(?:ificate)?|jwt|secret|public_key|private_key)[^\n]{0,80}VARCHAR\s*\(\s*255\s*\)|VARCHAR\s*\(\s*255\s*\)[^\n]{0,80}(?:key|sig(?:nature)?|token|cert|jwt)")),
    Rule("hardcoded-alg", "agility", "P1", _compile(r"(?i)(?:alg|algorithm)\s*[:=]\s*[\"'](?:RS256|ES256|EdDSA|PS256)[\"']")),
    # Positive PQC evidence
    Rule("ML-KEM", "transport", "NO KNOWN PQ EXPOSURE", _compile(r"\bML-?KEM(?:-?(?:512|768|1024))?\b|\bX25519MLKEM768\b|\bmlkem768x25519\b"), "PQC KEM present — verify negotiation on every hop"),
    Rule("ML-DSA", "auth", "NO KNOWN PQ EXPOSURE", _compile(r"\bML-?DSA(?:-?(?:44|65|87))?\b|\bDilithium\b"), "PQC signature present — confirm production use"),
    Rule("SLH-DSA", "auth", "NO KNOWN PQ EXPOSURE", _compile(r"\bSLH-?DSA\b|\bSPHINCS\+?\b"), "PQC hash-based signature present"),
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cbom_scan.py",
        description=(
            "Scan a directory for cryptographic leads that feed a post-quantum "
            "readiness CBOM. Read-only. Writes JSON findings to stdout by default."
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
        help="Skip the first N findings before applying --limit (default: 0)",
    )
    parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="GLOB",
        help="Glob relative to the scan root to exclude (repeatable)",
    )
    return parser


def die(message: str, code: int = 2) -> None:
    print(f"Error: {message}", file=sys.stderr)
    sys.exit(code)


def validate_args(args: argparse.Namespace) -> Path:
    if args.limit < 0:
        die(f"--limit must be >= 0. Received: {args.limit}")
    if args.offset < 0:
        die(f"--offset must be >= 0. Received: {args.offset}")
    root = Path(args.path).expanduser().resolve()
    if not root.exists():
        die(
            f"path '{args.path}' was not found. "
            f"Pass an existing directory or file, for example: "
            f"python3 scripts/cbom_scan.py ."
        )
    return root


def should_skip_dir(name: str) -> bool:
    return name in SKIP_DIR_NAMES or name.startswith(".")


def glob_to_regex(pattern: str) -> Pattern[str]:
    """Translate a glob with `**` path segments into a full-match regex.

    Python 3.8 ``Path.match`` does not treat ``**`` as recursive across nested
    directories, so ``**/testdata/**`` would miss ``src/testdata/nested/key.pem``.
    """
    parts: List[str] = ["^"]
    i = 0
    while i < len(pattern):
        if pattern.startswith("**/", i):
            parts.append("(?:.+/)?")
            i += 3
        elif pattern.startswith("**", i):
            parts.append(".*")
            i += 2
        elif pattern[i] == "*":
            parts.append("[^/]*")
            i += 1
        elif pattern[i] == "?":
            parts.append("[^/]")
            i += 1
        else:
            parts.append(re.escape(pattern[i]))
            i += 1
    parts.append("$")
    return re.compile("".join(parts))


def strip_dot_slash(value: str) -> str:
    """Remove a literal ``./`` prefix only; keep leading dots on names like ``.env``."""
    if value.startswith("./"):
        return value[2:]
    return value


def path_is_excluded(rel: str, excludes: Sequence[str]) -> bool:
    rel = strip_dot_slash(rel)
    for pattern in excludes:
        normalized = strip_dot_slash(pattern)
        if glob_to_regex(normalized).match(rel):
            return True
    return False


def is_probably_text(path: Path) -> bool:
    suffix = path.suffix.lower()
    if suffix in SKIP_SUFFIXES:
        return False
    if suffix in TEXT_FALLBACK_SUFFIXES or path.name.lower() in {
        "dockerfile",
        "makefile",
        "jenkinsfile",
        "vagrantfile",
    }:
        return True
    # Unknown extension: sniff for NUL bytes
    try:
        with path.open("rb") as handle:
            sample = handle.read(8192)
        return b"\x00" not in sample
    except OSError:
        return False


def _file_passes_filters(
    path: Path,
    rel: str,
    excludes: Sequence[str],
    skip_resolved: set,
) -> bool:
    # Exclusions first so excluded symlink loops never call resolve().
    if path_is_excluded(rel, excludes):
        return False
    try:
        resolved = path.resolve()
    except (OSError, RuntimeError):
        return False
    if resolved in skip_resolved:
        return False
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            return False
    except OSError:
        return False
    return is_probably_text(path)


def same_file(left: Path, right: Path) -> bool:
    """True if both paths name the same file (resolved path or inode)."""
    try:
        if left.resolve() == right.resolve():
            return True
    except (OSError, RuntimeError):
        pass
    try:
        left_stat = left.stat()
        right_stat = right.stat()
    except OSError:
        return False
    return (left_stat.st_ino, left_stat.st_dev) == (right_stat.st_ino, right_stat.st_dev)


def iter_files(
    root: Path,
    excludes: Sequence[str],
    skip_paths: Optional[set] = None,
    walk_errors: Optional[List[OSError]] = None,
) -> Iterator[Path]:
    skip_resolved = skip_paths or set()
    errors = walk_errors if walk_errors is not None else []

    if root.is_file():
        rel = root.name
        if _file_passes_filters(root, rel, excludes, skip_resolved):
            yield root
        return

    def onerror(err: OSError) -> None:
        errors.append(err)
        name = getattr(err, "filename", None) or "?"
        detail = err.strerror or str(err)
        print(
            f"Warning: could not enumerate '{name}': {detail}",
            file=sys.stderr,
        )

    for dirpath, dirnames, filenames in os.walk(root, onerror=onerror):
        dirnames[:] = [d for d in dirnames if not should_skip_dir(d)]
        current = Path(dirpath)
        for name in filenames:
            path = current / name
            rel = path.relative_to(root).as_posix()
            if _file_passes_filters(path, rel, excludes, skip_resolved):
                yield path


def snippet_of(line: str, limit: int = 160) -> str:
    cleaned = " ".join(line.strip().split())
    if len(cleaned) <= limit:
        return cleaned
    return cleaned[: limit - 1] + "…"


def scan_file(path: Path, root: Path) -> List[Finding]:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        print(f"Warning: skipped '{path}': {exc}", file=sys.stderr)
        return []

    try:
        rel = path.relative_to(root).as_posix()
    except ValueError:
        rel = str(path)
    findings: List[Finding] = []
    seen_on_line: set[Tuple[int, str]] = set()

    for line_no, line in enumerate(text.splitlines(), start=1):
        for rule in RULES:
            if not rule.pattern.search(line):
                continue
            key = (line_no, rule.algorithm)
            if key in seen_on_line:
                continue
            seen_on_line.add(key)
            findings.append(
                Finding(
                    file=rel,
                    line=line_no,
                    algorithm=rule.algorithm,
                    category=rule.category,
                    suggested_tier=rule.suggested_tier,
                    snippet=snippet_of(line),
                    note=rule.note,
                )
            )
    return findings


def summarize(findings: Sequence[Finding]) -> dict:
    by_algorithm: dict[str, int] = {}
    by_tier: dict[str, int] = {}
    for finding in findings:
        by_algorithm[finding.algorithm] = by_algorithm.get(finding.algorithm, 0) + 1
        by_tier[finding.suggested_tier] = by_tier.get(finding.suggested_tier, 0) + 1
    return {
        "total": len(findings),
        "by_algorithm": dict(sorted(by_algorithm.items())),
        "by_tier": dict(sorted(by_tier.items())),
    }


def scan(
    root: Path,
    excludes: Sequence[str],
    skip_paths: Optional[set] = None,
) -> List[Finding]:
    all_findings: List[Finding] = []
    file_count = 0
    scan_root = root if root.is_dir() else root.parent
    walk_errors: List[OSError] = []
    for path in iter_files(
        root, excludes, skip_paths=skip_paths, walk_errors=walk_errors
    ):
        file_count += 1
        all_findings.extend(scan_file(path, scan_root))

    if root.is_dir():
        try:
            root_resolved = root.resolve()
        except OSError:
            root_resolved = root
        for err in walk_errors:
            name = getattr(err, "filename", None)
            if name is None:
                continue
            try:
                if Path(name).resolve() == root_resolved:
                    die(
                        f"could not enumerate scan root '{root}'. "
                        f"Check that the directory exists and is readable."
                    )
            except OSError:
                die(
                    f"could not enumerate scan root '{root}'. "
                    f"Check that the directory exists and is readable."
                )

    print(f"Scanned {file_count} file(s); {len(all_findings)} lead(s).", file=sys.stderr)
    all_findings.sort(key=lambda f: (f.file, f.line, f.algorithm))
    return all_findings


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    root = validate_args(args)

    skip_paths: set = set()
    out_path: Optional[Path] = None
    if args.output:
        out_path = Path(args.output).expanduser()
        try:
            out_resolved = out_path.resolve()
        except OSError:
            out_resolved = (Path.cwd() / out_path).resolve()
        try:
            root_resolved = root.resolve()
        except OSError:
            root_resolved = root
        if out_resolved == root_resolved or (
            root.is_file() and out_path.exists() and same_file(root, out_path)
        ):
            die(
                f"--output '{out_path}' refers to the same file as the scan "
                f"input '{root}'. Pass a different report path, for example: "
                f"python3 scripts/cbom_scan.py {root} --output cbom-leads.json"
            )
        skip_paths.add(out_resolved)

    findings = scan(root, args.exclude, skip_paths=skip_paths)
    total = len(findings)
    window = findings[args.offset : args.offset + args.limit]

    payload = {
        "root": str(root),
        "offset": args.offset,
        "limit": args.limit,
        "returned": len(window),
        "total_matches": total,
        "summary": summarize(window),
        "findings": [asdict(f) for f in window],
        "notes": [
            "Treat every match as a lead. Confirm by reading surrounding code before promoting to a finding.",
            "suggested_tier is a starting hint; re-classify after context review.",
        ],
    }

    text = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    if out_path is not None:
        try:
            out_path.write_text(text, encoding="utf-8")
        except OSError as exc:
            die(f"could not write '{out_path}': {exc}. Check the path exists and is writable.")
        print(f"Wrote {len(window)} lead(s) to {out_path}", file=sys.stderr)
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
