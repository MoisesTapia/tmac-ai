"""TMAC root package."""
# Version is the single source of truth — read from package metadata.
# Only pyproject.toml needs to be updated on each release bump.
try:
    from importlib.metadata import version as _pkg_version
    __version__: str = _pkg_version("tmac-stride")
except Exception:
    __version__ = "2.5.0"  # fallback for editable installs without metadata
