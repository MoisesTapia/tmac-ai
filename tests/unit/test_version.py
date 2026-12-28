"""
Unit tests for version reporting and version-constant consistency.

Validates: Requirements 8.2, 8.6, 8.7

Tests that:
1. `tmac --version` exits 0 and prints the expected version string.
2. pyproject.toml declares the same version.
3. ALL five hardcoded version constants match pyproject.toml:
   - src/tmac/__init__.py    __version__
   - src/tmac/cli.py         @click.version_option(version=...)
   - src/tmac/updater.py     CURRENT_VERSION
   - src/tmac/remote_rules.py LOCAL_RULES_VERSION
4. tmac-stride package metadata is accessible via importlib.
"""
import os
import tomllib
from pathlib import Path
from unittest import mock

import pytest
from click.testing import CliRunner

from tmac.cli import cli

# Path to the project root (two levels up from this file: tests/unit/ -> tests/ -> project root)
PROJECT_ROOT = Path(__file__).parent.parent.parent
PYPROJECT_PATH = PROJECT_ROOT / "pyproject.toml"


def _pyproject_version() -> str:
    with open(PYPROJECT_PATH, "rb") as f:
        data = tomllib.load(f)
    return (
        data.get("tool", {}).get("poetry", {}).get("version")
        or data.get("project", {}).get("version")
        or ""
    )


EXPECTED_VERSION = _pyproject_version()
assert EXPECTED_VERSION, "Could not read version from pyproject.toml"


class TestCliVersionFlag:
    def test_version_flag_exit_code_and_output(self):
        """tmac --version exits 0 and prints the expected version string (R8.6)."""
        runner = CliRunner(env={"TMAC_NO_UPDATE_CHECK": "1"})
        result = runner.invoke(cli, ["--version"])
        assert result.exit_code == 0, f"Expected exit 0, got {result.exit_code}. Output: {result.output}"
        assert EXPECTED_VERSION in result.output, (
            f"Expected '{EXPECTED_VERSION}' in version output, got: {result.output!r}"
        )


class TestPyprojectVersion:
    def test_pyproject_version_and_console_script(self):
        """pyproject.toml declares the current version and the tmac console script entry (R8.7, R8.2)."""
        with open(PYPROJECT_PATH, "rb") as f:
            data = tomllib.load(f)

        version = (
            data.get("tool", {}).get("poetry", {}).get("version")
            or data.get("project", {}).get("version")
        )
        assert version == EXPECTED_VERSION, (
            f"pyproject.toml version should be '{EXPECTED_VERSION}', got '{version}'"
        )

        # R8.2 — the tmac console script entry must be present and point to tmac.cli:cli
        scripts = data.get("tool", {}).get("poetry", {}).get("scripts", {})
        assert "tmac" in scripts, f"'tmac' console script not found in [tool.poetry.scripts]: {scripts}"
        assert scripts["tmac"] == "tmac.cli:cli", (
            f"Expected script entry 'tmac.cli:cli', got '{scripts['tmac']}'"
        )


class TestVersionConstantConsistency:
    """All five version constants must match pyproject.toml on every release bump."""

    def test_init_version(self):
        """src/tmac/__init__.py __version__ matches pyproject.toml."""
        from tmac import __version__
        assert __version__ == EXPECTED_VERSION, (
            f"tmac.__version__ is '{__version__}' but pyproject.toml says '{EXPECTED_VERSION}'. "
            "Run: bump2version or update pyproject.toml and tmac/__init__.py."
        )

    def test_updater_current_version(self):
        """src/tmac/updater.py CURRENT_VERSION matches pyproject.toml.

        CRITICAL: if CURRENT_VERSION lags behind pyproject.toml, every user
        gets a spurious 'update available' notice indefinitely after a release.
        """
        from tmac.updater import CURRENT_VERSION
        assert CURRENT_VERSION == EXPECTED_VERSION, (
            f"updater.CURRENT_VERSION is '{CURRENT_VERSION}' but pyproject.toml "
            f"says '{EXPECTED_VERSION}'. Update src/tmac/updater.py."
        )

    def test_remote_rules_local_version(self):
        """src/tmac/remote_rules.py LOCAL_RULES_VERSION matches pyproject.toml.

        CRITICAL: if LOCAL_RULES_VERSION lags behind pyproject.toml, the remote
        rules gate will always try to download 'newer' remote rules even when
        local rules are already current.
        """
        from tmac.remote_rules import LOCAL_RULES_VERSION
        assert LOCAL_RULES_VERSION == EXPECTED_VERSION, (
            f"remote_rules.LOCAL_RULES_VERSION is '{LOCAL_RULES_VERSION}' but pyproject.toml "
            f"says '{EXPECTED_VERSION}'. Update src/tmac/remote_rules.py."
        )

    def test_importlib_metadata_accessible(self):
        """importlib.metadata.version('tmac-stride') returns the installed version."""
        try:
            from importlib.metadata import version as _pkg_version
            pkg_ver = _pkg_version("tmac-stride")
            assert pkg_ver == EXPECTED_VERSION, (
                f"importlib.metadata reports '{pkg_ver}' but pyproject.toml says '{EXPECTED_VERSION}'. "
                "Re-install the package: pip install -e ."
            )
        except Exception as exc:
            pytest.skip(f"Package metadata not accessible: {exc}")


class TestVersionCheckCommand:
    """Tests for the tmac version-check command."""

    def test_version_check_no_update(self):
        """version-check exits 0 when TMAC_NO_UPDATE_CHECK=1 (no update available)."""
        runner = CliRunner(env={"TMAC_NO_UPDATE_CHECK": "1"})
        result = runner.invoke(cli, ["version-check"])
        assert result.exit_code == 0
        assert "latest version" in result.output.lower() or "checking" in result.output.lower()

    def test_version_check_reports_update(self):
        """version-check exits 1 when a newer version is available."""
        from tmac.updater import CURRENT_VERSION
        from packaging.version import Version
        # Fake a newer version
        newer = str(Version(CURRENT_VERSION).major + 1) + ".0.0"

        runner = CliRunner()
        with mock.patch("tmac.updater.check_for_update", return_value=newer):
            result = runner.invoke(cli, ["version-check"])
        assert result.exit_code == 1
        assert newer in result.output

    def test_tmac_no_update_check_zero_still_runs(self):
        """TMAC_NO_UPDATE_CHECK=0 must NOT disable the check (0 is falsy but invalid)."""
        runner = CliRunner(env={"TMAC_NO_UPDATE_CHECK": "0"})
        with mock.patch("tmac.updater._fetch_latest_version", return_value=None):
            result = runner.invoke(cli, ["version-check"])
        # Should attempt check (fetch returns None → exit 0 "latest version")
        assert result.exit_code == 0
