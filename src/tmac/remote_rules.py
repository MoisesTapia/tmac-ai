"""Remote rules fetcher for TMAC.

Checks GitHub Pages for a newer rules manifest. When a newer version is
available, downloads the full rules JSON and writes it as a YAML-compatible
rules file to a local cache directory. The cache directory is then passed to
``RuleLoader`` as an extra rules directory, letting remote rules supplement or
override the built-in YAML files.

Cache location: ``~/.tmac/rules_cache/``
Manifest URL:   ``https://moisestapia.github.io/tmac-ai/rules/manifest.json``
Rules URL:      ``https://moisestapia.github.io/tmac-ai/rules/threats_remote.yaml``

Design principles:
  - **Fail-safe**: any error (network, parse, permissions) is silently logged and
    the scan continues using only local rules.
  - **Cache-first**: the manifest is fetched at most once per 24 hours unless
    ``force=True`` is passed.
  - **Non-breaking**: remote rules can only ADD or override individual rule IDs;
    they cannot remove built-in rules (RuleLoader uses a dict keyed by rule ID,
    so a later rule with the same ID silently wins).

Environment variables:
    TMAC_NO_REMOTE_RULES=1  — disables remote rules entirely (offline use, CI/CD).
    TMAC_REMOTE_RULES_URL   — override the manifest base URL (testing/enterprise).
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

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

_DEFAULT_BASE_URL = "https://moisestapia.github.io/tmac-ai/rules"
MANIFEST_PATH = "manifest.json"
RULES_PATH = "threats_remote.yaml"

CACHE_DIR = Path.home() / ".tmac" / "rules_cache"
MANIFEST_CACHE = CACHE_DIR / "manifest.json"
RULES_CACHE = CACHE_DIR / "threats_remote.yaml"
CACHE_TTL_SECONDS = 86_400  # 24 hours
REQUEST_TIMEOUT_SECONDS = 5

from tmac import __version__ as _tmac_version

LOCAL_RULES_VERSION: str = _tmac_version  # bumped via single source of truth (pyproject.toml)


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _base_url() -> str:
    url = os.environ.get("TMAC_REMOTE_RULES_URL", _DEFAULT_BASE_URL).rstrip("/")
    # Security: only allow HTTPS to prevent file:// or http:// rule injection
    # (file:// would let an attacker load local rules via env var manipulation)
    if not url.startswith("https://"):
        logger.warning(
            "remote_rules: TMAC_REMOTE_RULES_URL must start with https:// — "
            "ignoring override and using default URL"
        )
        return _DEFAULT_BASE_URL.rstrip("/")
    return url


def _fetch(url: str, *, timeout: int = REQUEST_TIMEOUT_SECONDS) -> Optional[bytes]:
    """Fetch a URL. Returns raw bytes or None on error."""
    try:
        req = Request(url, headers={"User-Agent": f"tmac-stride/{LOCAL_RULES_VERSION}"})
        with urlopen(req, timeout=timeout) as resp:  # noqa: S310
            return resp.read()
    except (URLError, OSError):
        return None
    except Exception:
        return None


def _read_manifest_cache() -> Optional[dict]:
    """Return the cached manifest or None if missing/expired/corrupt."""
    try:
        if not MANIFEST_CACHE.exists():
            return None
        with open(MANIFEST_CACHE, encoding="utf-8") as f:
            data = json.load(f)
        if time.time() - float(data.get("_cached_at", 0)) > CACHE_TTL_SECONDS:
            return None
        return data
    except Exception:
        return None


def _write_manifest_cache(manifest: dict) -> None:
    try:
        CACHE_DIR.mkdir(parents=True, exist_ok=True)
        manifest["_cached_at"] = time.time()
        with open(MANIFEST_CACHE, "w", encoding="utf-8") as f:
            json.dump(manifest, f)
    except Exception:
        pass


def _rules_cache_is_valid(remote_version: str) -> bool:
    """Return True if the cached rules file exists and matches remote_version."""
    try:
        if not RULES_CACHE.exists():
            return False
        # Quick header check: first line of the YAML file contains the version.
        first_line = RULES_CACHE.read_text(encoding="utf-8").splitlines()[0]
        return remote_version in first_line
    except Exception:
        return False


def _download_rules(remote_version: str, expected_sha256: str = "") -> bool:
    """Download the remote rules YAML, verify SHA-256, and save to cache."""
    url = f"{_base_url()}/{RULES_PATH}"
    raw = _fetch(url)
    if not raw:
        logger.debug("remote_rules: failed to download rules from %s", url)
        return False
    # Integrity check: verify SHA-256 matches the manifest's declared hash
    if expected_sha256:
        import hashlib
        actual = hashlib.sha256(raw).hexdigest()
        if actual != expected_sha256:
            logger.warning(
                "remote_rules: SHA-256 mismatch for %s — expected %s, got %s. "
                "Discarding download (possible cache poisoning or MITM).",
                url, expected_sha256[:16] + "…", actual[:16] + "…",
            )
            return False
    try:
        CACHE_DIR.mkdir(parents=True, exist_ok=True)
        # Prepend a version marker so _rules_cache_is_valid can check it.
        content = f"# version: {remote_version}\n" + raw.decode("utf-8", errors="replace")
        RULES_CACHE.write_text(content, encoding="utf-8")
        logger.debug("remote_rules: cached rules v%s to %s", remote_version, RULES_CACHE)
        return True
    except Exception as e:
        logger.debug("remote_rules: failed to write rules cache: %s", e)
        return False


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def get_remote_rules_dir(*, force: bool = False) -> Optional[str]:
    """Return a path to a directory containing remote rules, or None.

    Downloads and caches the remote rules manifest and rule file. When a newer
    rules version is available on GitHub Pages, the new rules are downloaded and
    the cache directory is returned so ``RuleLoader`` can load them as an extra
    rules directory.

    Returns:
        Absolute path to the cache directory (string) if remote rules are available
        and up-to-date in cache, or ``None`` if remote rules are unavailable or
        disabled.
    """
    if os.environ.get("TMAC_NO_REMOTE_RULES", "").strip() in ("1", "true", "yes"):
        return None

    # 1. Check/refresh manifest
    manifest = None if force else _read_manifest_cache()
    if manifest is None:
        raw = _fetch(f"{_base_url()}/{MANIFEST_PATH}")
        if not raw:
            logger.debug("remote_rules: manifest not reachable — using local rules only")
            return None
        try:
            manifest = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            logger.debug("remote_rules: manifest parse error — using local rules only")
            return None
        _write_manifest_cache(manifest)

    remote_version = manifest.get("version", "")
    if not remote_version:
        return None

    # 2. Skip download if local rules are already at or ahead of remote version
    try:
        from packaging.version import Version  # type: ignore[import]
        if Version(remote_version) <= Version(LOCAL_RULES_VERSION):
            logger.debug(
                "remote_rules: local rules v%s >= remote v%s — skipping download",
                LOCAL_RULES_VERSION, remote_version,
            )
            return None
    except Exception:
        pass  # fall through to cache check

    # 3. Use cached rules if they already match the remote version
    if _rules_cache_is_valid(remote_version):
        logger.debug("remote_rules: using cached rules v%s", remote_version)
        return str(CACHE_DIR)

    # 4. Download and cache the remote rules (with SHA-256 integrity verification)
    expected_sha256 = manifest.get("sha256", "")
    if _download_rules(remote_version, expected_sha256=expected_sha256):
        return str(CACHE_DIR)

    return None


def clear_cache() -> None:
    """Delete the local rules cache (manifest + rules file).

    Used by ``tmac update-rules --clear``.
    """
    for path in (MANIFEST_CACHE, RULES_CACHE):
        try:
            path.unlink(missing_ok=True)
        except Exception:
            pass
    logger.debug("remote_rules: cache cleared")
