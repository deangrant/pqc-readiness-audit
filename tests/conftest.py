"""Shared fixtures for cbom_scan.py tests."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

_SCRIPT = (
    Path(__file__).resolve().parents[1]
    / "skills"
    / "pqc-readiness-audit"
    / "scripts"
    / "cbom_scan.py"
)


def _load_cbom_scan():
    """Load cbom_scan.py as a module named ``cbom_scan``."""
    if "cbom_scan" in sys.modules:
        return sys.modules["cbom_scan"]
    spec = importlib.util.spec_from_file_location("cbom_scan", _SCRIPT)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {_SCRIPT}")
    module = importlib.util.module_from_spec(spec)
    sys.modules["cbom_scan"] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="session")
def cbom():
    """Session-scoped loaded cbom_scan module."""
    return _load_cbom_scan()


class FatalError(Exception):
    """Raised by FakeDiagnostics.fatal instead of sys.exit."""

    def __init__(self, message: str, code: int = 2) -> None:
        super().__init__(message)
        self.message = message
        self.code = code


class FakeDiagnostics:
    """Test double that records diagnostics and raises on fatal."""

    def __init__(self) -> None:
        self.infos: list[str] = []
        self.warns: list[str] = []

    def info(self, message: str) -> None:
        self.infos.append(message)

    def warn(self, message: str) -> None:
        self.warns.append(message)

    def fatal(self, message: str, code: int = 2) -> None:
        raise FatalError(message, code)


@pytest.fixture
def diagnostics() -> FakeDiagnostics:
    """Fresh FakeDiagnostics per test."""
    return FakeDiagnostics()
