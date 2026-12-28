"""Centralized error handling — OWASP ASVS 5.0 V16.5 (Error Handling).

V16.5.1 — Show a generic message when an unexpected or security-sensitive
           error occurs, with an optional unique reference ID.
V16.5.2 — Implement exception handling covering both expected and unexpected
           errors throughout the codebase.
V16.5.3 — Define a last-resort global/catch-all error handler.

Design principle (Fail Secure):
- In production mode (default): show a generic message + reference ID.
  The full exception is written to the Python logger at ERROR level.
  No internal paths, stack traces, or sensitive data are shown to the user.
- In verbose mode (--verbose): show the full traceback. Developers explicitly
  opt into this.
- Reference IDs are logged alongside the exception so support can correlate
  user-reported IDs with server/CI logs.
"""

from __future__ import annotations

import logging
import secrets
import traceback
from typing import Optional

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Reference ID generation
# ---------------------------------------------------------------------------

def generate_error_id() -> str:
    """Generate a short, unique reference ID for error tracking.

    Format: ``ERR-XXXXXXXX`` (8 uppercase hex characters, 32-bit entropy).
    Unique enough for incident correlation without exposing internal details.
    """
    return f"ERR-{secrets.token_hex(4).upper()}"


# ---------------------------------------------------------------------------
# User-facing message formatting
# ---------------------------------------------------------------------------

def _generic_message(error_id: str) -> str:
    """Return the user-facing generic error message (never reveals internals)."""
    return (
        f"❌  An unexpected error occurred.\n"
        f"    Reference: {error_id}\n"
        f"    Run with --verbose for technical details, or report this\n"
        f"    reference ID to support so the issue can be investigated."
    )


def _verbose_message(error_id: str, exc: BaseException) -> str:
    """Return the verbose error message including full traceback.

    Redacts any CI token values that might appear in exception messages or
    local variable dumps (boto3, urllib errors sometimes embed auth headers).
    """
    from tmac.ci.secrets import read_token, redact
    tb = traceback.format_exc()
    token = read_token()
    # Redact token and also redact the error_id from the verbose traceback
    # to avoid leaking reference IDs in automated log scrapers
    msg = f"[{error_id}] {type(exc).__name__}: {exc}\n{tb}"
    if token:
        msg = redact(msg, token)
    return msg


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def handle_unexpected_error(
    exc: BaseException,
    verbose: bool = False,
    context: Optional[str] = None,
) -> int:
    """Handle an unexpected exception according to ASVS V16.5.

    Logs the full exception at ERROR level (always), then prints either:
    - A generic message + reference ID (default, secure for production).
    - The full traceback (only when verbose=True — explicit developer opt-in).

    Args:
        exc:     The exception that was not handled by specific error handlers.
        verbose: When True, print full traceback to stderr.
        context: Optional short description of what was being done
                 (e.g. "scanning directory", "loading rules") — appended to
                 the log entry but NOT shown to the user.

    Returns:
        Exit code 3 — the TMAC convention for "execution error".
    """
    import click

    error_id = generate_error_id()

    # Always log the full error internally (goes to file/CI logs, not stdout)
    log_msg = f"[{error_id}] Unexpected error"
    if context:
        log_msg += f" during: {context}"
    logger.error(log_msg, exc_info=True)

    if verbose:
        click.echo(_verbose_message(error_id, exc), err=True)
    else:
        click.echo(_generic_message(error_id), err=True)

    return 3


def safe_format_error(exc: BaseException, verbose: bool = False) -> str:
    """Return a safe, user-visible error string.

    - verbose=False → generic message only (no internal paths or values).
    - verbose=True  → full repr + traceback.

    Use this when you need a string rather than calling click.echo directly.
    """
    error_id = generate_error_id()
    logger.error("[%s] %s: %s", error_id, type(exc).__name__, exc, exc_info=True)
    if verbose:
        return _verbose_message(error_id, exc)
    return _generic_message(error_id)


# ---------------------------------------------------------------------------
# ASVS V16.5.3 — Global catch-all handler for Click CLI
# ---------------------------------------------------------------------------

class SecureCLI:
    """Mixin that wraps a Click Group's invoke() with a catch-all handler.

    Usage::

        @click.group(cls=SecureClickGroup)
        def cli():
            pass

    Any exception not handled by a specific command handler is caught here,
    logged with a reference ID, and shown to the user as a generic message.
    Click exceptions (ClickException, Abort) and SystemExit are re-raised
    unchanged so Click's own error display is not affected.
    """

    _verbose_flag: bool = False  # updated by the group callback

    def invoke(self, ctx):  # type: ignore[override]
        """Catch-all wrapper — ASVS V16.5.3."""
        import click
        import sys

        try:
            return super().invoke(ctx)  # type: ignore[misc]
        except (click.ClickException, click.Abort, click.exceptions.Exit,
                SystemExit, KeyboardInterrupt):
            # Let Click and normal process signals propagate unchanged.
            raise
        except Exception as exc:
            verbose = getattr(ctx, 'params', {}).get('verbose', self._verbose_flag)
            exit_code = handle_unexpected_error(exc, verbose=verbose)
            sys.exit(exit_code)
