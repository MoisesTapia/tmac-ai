"""Version update checker for TMAC.

Checks PyPI for a newer version of tmac-stride and displays a notice if one is
available. Results are cached for 24 hours in ``~/.tmac/update_check.json`` to
avoid hitting PyPI on every invocation.

The check is designed to be **completely fail-safe**: any network error, timeout,
permission error, or unexpected exception is silently ignored so the update check
never interrupts, delays, or crashes the normal tool operation.

Environment variables:
    TMAC_NO_UPDATE_CHECK=1  — disables the check entirely (CI/CD, offline use).
"""

from __future__ import annotations

import json
import logging
import os
import time
from pathlib import Path
from typing import Optional
from urllib.error import URLError
from urllib.request import Request, urlopen

logger = logging.getLogger(__name__)

from tmac import __version__ as _tmac_version

CURRENT_VERSION: str = _tmac_version
PYPI_URL = "https://pypi.org/pypi/tmac-stride/json"
CACHE_DIR = Path.home() / ".tmac"
CACHE_FILE = CACHE_DIR / "update_check.json"
CACHE_TTL_SECONDS = 86_400  # 24 hours
REQUEST_TIMEOUT_SECONDS = 3  # never block the CLI


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _fetch_latest_version() -> Optional[str]:
    """Fetch the latest version from PyPI. Returns None on any failure."""
    try:
        req = Request(
            PYPI_URL,
            headers={"User-Agent": f"tmac-stride/{CURRENT_VERSION} (update-check)"},
        )
        with urlopen(req, timeout=REQUEST_TIMEOUT_SECONDS) as resp:  # noqa: S310
            data = json.loads(resp.read().decode("utf-8"))
        return str(data.get("info", {}).get("version", ""))
    except (URLError, OSError, ValueError, KeyError):
        return None
    except Exception:
        return None


def _read_cache() -> Optional[dict]:
    """Read cached result. Returns None if missing, expired, or corrupt."""
    try:
        if not CACHE_FILE.exists():
            return None
        with open(CACHE_FILE, encoding="utf-8") as f:
            data = json.load(f)
        if time.time() - float(data.get("timestamp", 0)) > CACHE_TTL_SECONDS:
            return None
        return data
    except Exception:
        return None


def _write_cache(latest_version: str) -> None:
    """Persist the check result. Silently ignores write errors."""
    try:
        CACHE_DIR.mkdir(parents=True, exist_ok=True)
        with open(CACHE_FILE, "w", encoding="utf-8") as f:
            json.dump({"timestamp": time.time(), "latest_version": latest_version}, f)
    except Exception:
        pass


def _version_is_newer(candidate: str, current: str) -> bool:
    """Return True if *candidate* version is strictly newer than *current*.

    Uses ``packaging.version.Version`` for correct semver comparison.
    Returns False (never True) on any parse failure — a spurious update
    notice is worse than no notice at all.
    """
    try:
        from packaging.version import Version  # type: ignore[import]
        return Version(candidate) > Version(current)
    except Exception:
        # packaging unavailable or invalid version string — fail safe (no notice)
        return False


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def check_for_update(*, force: bool = False) -> Optional[str]:
    """Return the latest version string if newer than the current version; else None.

    Consults the cache first (24-hour TTL). On a cache miss, queries PyPI.

    Args:
        force: Skip the cache and always fetch from PyPI (used by ``tmac version-check``).

    Returns:
        A version string like ``"2.4.0"`` when an update is available, or ``None``
        when already up-to-date, the check fails, or ``TMAC_NO_UPDATE_CHECK=1``.
    """
    if os.environ.get("TMAC_NO_UPDATE_CHECK", "").strip() in ("1", "true", "yes"):
        return None

    cached = None if force else _read_cache()
    if cached:
        latest = cached.get("latest_version", "")
    else:
        latest = _fetch_latest_version()
        if latest:
            _write_cache(latest)

    if not latest:
        return None

    return latest if _version_is_newer(latest, CURRENT_VERSION) else None


def print_update_notice(latest_version: str, *, err: bool = True) -> None:
    """Print a user-friendly update notice.

    Args:
        latest_version: The newer version available on PyPI.
        err: When True (default), write to stderr so it doesn't pollute
             piped output.
    """
    import click

    click.echo(
        f"\n  📦  A new version of TMAC is available: {latest_version}  "
        f"(current: {CURRENT_VERSION})\n"
        "     Upgrade:  pip install --upgrade tmac-stride\n",
        err=err,
    )
