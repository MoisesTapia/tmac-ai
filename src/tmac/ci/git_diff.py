"""Git diff helper for TMAC CI — computes the Changed_File_Set.

This module is the *only* module in the CI layer that interacts with git.
It never imports any TMAC engine module and never places a token on a command line.

Only stdlib dependencies: subprocess, fnmatch.
"""

import fnmatch
import subprocess
from collections.abc import Sequence
from os import fspath
from pathlib import Path

# ---------------------------------------------------------------------------
# Format → file patterns used for delta detection
# ---------------------------------------------------------------------------

#: Maps IaC format names to the file-extension globs the CI diff should track.
#: Used by ``changed_tf_files`` and ``changed_iac_files_by_format``.
FORMAT_PATTERNS: dict[str, tuple[str, ...]] = {
    "terraform": ("*.tf", "*.tofu"),
    "cfn":       ("*.yaml", "*.yml", "*.json", "*.template"),
    "k8s":       ("*.yaml", "*.yml"),
    "bicep":     ("*.bicep", "*.json", "*.jsonc", "*.template"),
    "compose":   (
        "docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml",
        "docker-compose*.yml", "docker-compose*.yaml",
        "compose*.yml", "compose*.yaml",
        "*.compose.yml", "*.compose.yaml",
    ),
}

#: Superset of all individual format patterns — used by ``format="all"``.
_ALL_PATTERNS: tuple[str, ...] = (
    "*.tf", "*.tofu",
    "*.yaml", "*.yml",
    "*.json", "*.jsonc", "*.template",
    "*.bicep",
    "docker-compose.yml", "docker-compose.yaml",
    "compose.yml", "compose.yaml",
)


class GitRefError(Exception):
    """Raised when a git ref is missing or cannot be resolved.

    Attributes:
        ref_label: A human-readable name identifying which ref failed,
                   e.g. "base_ref" or "head_ref".
        ref_value: The actual ref string that could not be resolved.
    """

    def __init__(self, ref_label: str, ref_value: str | None) -> None:
        self.ref_label = ref_label
        self.ref_value = ref_value
        super().__init__(
            f"Cannot resolve {ref_label} '{ref_value}': "
            "ref is missing or not a valid git object."
        )


def changed_tf_files(
    base_ref: str,
    head_ref: str,
    repo_dir: str = ".",
    pattern: "str | Sequence[str]" = ("*.tf", "*.tofu"),
) -> list[str]:
    """Return the Changed_File_Set for a git range.

    Computes the set of files that (a) match *pattern* (fnmatch on basename) and
    (b) were Added, Modified, or Renamed between *base_ref* and *head_ref*.

    Algorithm:
    1. Validate both refs with ``git -C <repo_dir> rev-parse --verify <ref>``.
       Raises :class:`GitRefError` for the first ref that cannot be resolved,
       naming it by *ref_label* (R1.7, R1.8).
    2. Run ``git -C <repo_dir> diff --name-status --diff-filter=AMR <base>...<head>``.
    3. For rename lines (``Rxxx<TAB>old<TAB>new``), keep the **new** path.
    4. Filter: keep only paths whose basename matches *pattern* via :func:`fnmatch.fnmatch`.
    5. Return a **sorted, de-duplicated** list of paths (determinism, R1.2, R1.3).

    Args:
        base_ref: The base git ref (e.g. the merge-base SHA, branch name, or tag).
        head_ref: The head git ref (e.g. the PR/MR head SHA or branch).
        repo_dir: Path to the git repository root.  Defaults to ``"."``.
        pattern:  Glob pattern applied to the file's basename.  Defaults to ``"*.tf"``.

    Returns:
        A sorted, de-duplicated list of file paths relative to *repo_dir*.

    Raises:
        GitRefError: If either ref cannot be resolved by git.
        subprocess.CalledProcessError: If git exits unexpectedly for any other reason.
    """
    repo_path = fspath(Path(repo_dir))

    # --- Step 1: validate both refs ---
    base_ref = _resolve_base_ref(base_ref, repo_path)
    _validate_ref("head_ref", head_ref, repo_path)

    # --- Step 2: compute the diff ---
    result = subprocess.run(
        [
            # quotepath=false: otherwise non-ASCII file names come back escaped.
            "git", "-C", repo_path, "-c", "core.quotepath=false",
            # --relative: paths relative to repo_dir (and limited to it), since
            # callers join them onto repo_dir.
            "diff", "--relative", "--name-status", "--diff-filter=AMR",
            f"{base_ref}...{head_ref}",
        ],
        capture_output=True,
        text=True,
        check=True,
    )

    # --- Steps 3 & 4: parse output, extract paths, filter ---
    paths: set[str] = set()
    for line in result.stdout.splitlines():
        line = line.rstrip("\n")
        if not line:
            continue

        parts = line.split("\t")
        status_code = parts[0]

        if status_code.startswith("R"):
            # Rename: R<score> <TAB> old_path <TAB> new_path
            if len(parts) < 3:
                continue
            file_path = parts[2]
        else:
            # Added (A) or Modified (M): <status> <TAB> <path>
            if len(parts) < 2:
                continue
            file_path = parts[1]

        basename = Path(file_path).name
        patterns = (pattern,) if isinstance(pattern, str) else tuple(pattern)
        if any(fnmatch.fnmatch(basename, p) for p in patterns):
            paths.add(file_path)

    # --- Step 5: return sorted, de-duplicated list ---
    return sorted(paths)


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _validate_ref(ref_label: str, ref_value: str, repo_path: str) -> None:
    """Run ``git rev-parse --verify`` for *ref_value*; raise GitRefError if it fails."""
    # Explicit check for refs starting with '-': git may interpret them as options,
    # and rev-parse might not reliably reject all dangerous variants in future git versions.
    if ref_value.startswith("-"):
        raise GitRefError(ref_label=ref_label, ref_value=ref_value)
    proc = subprocess.run(
        ["git", "-C", repo_path, "rev-parse", "--verify", ref_value],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        raise GitRefError(ref_label=ref_label, ref_value=ref_value)


def changed_policy_files(
    base_ref: str,
    head_ref: str,
    repo_dir: str = ".",
    names: "Sequence[str]" = (),
    directories: "Sequence[str]" = (),
) -> list[str]:
    """Files in a git range that change what TMAC reports.

    Looks at the whole repository, including deletions and both sides of renames.
    *names* are file basenames; *directories* match any file below them.
    Paths are returned relative to the repository root.
    """
    repo_path = fspath(Path(repo_dir))
    base_ref = _resolve_base_ref(base_ref, repo_path)
    _validate_ref("head_ref", head_ref, repo_path)
    result = subprocess.run(
        [
            "git", "-C", repo_path, "-c", "core.quotepath=false",
            "diff", "--no-renames", "--name-only", f"{base_ref}...{head_ref}",
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    prefixes = tuple(Path(d).as_posix().rstrip("/") + "/" for d in directories)
    return sorted(
        path for path in result.stdout.splitlines()
        if Path(path).name in names or any(f"/{prefix}" in f"/{path}" for prefix in prefixes)
    )


def _resolve_base_ref(ref_value: str, repo_path: str) -> str:
    """Return *ref_value*, or its ``origin/`` counterpart if only that exists.

    CI pull-request checkouts are detached: the target branch ``main`` is present
    only as ``origin/main``.
    """
    try:
        _validate_ref("base_ref", ref_value, repo_path)
        return ref_value
    except GitRefError:
        if ref_value.startswith("-"):
            raise
        remote_ref = "origin/" + ref_value.removeprefix("refs/heads/")
        try:
            _validate_ref("base_ref", remote_ref, repo_path)
        except GitRefError:
            raise GitRefError(ref_label="base_ref", ref_value=ref_value) from None
        return remote_ref


def changed_iac_files_by_format(
    base_ref: str,
    head_ref: str,
    repo_dir: str = ".",
    iac_format: str = "terraform",
) -> dict[str, list[str]]:
    """Return changed IaC files grouped by format for a git range.

    For single formats (terraform / cfn / k8s / bicep / compose), returns a
    dict with one key.  For ``iac_format="all"``, each format gets its own
    entry and files are routed based on basename matching — a file may appear
    under multiple format keys if the patterns overlap (e.g. a ``.yaml`` file
    matches both ``cfn`` and ``k8s``); the caller is responsible for routing
    ambiguous files via ``parser.can_parse()``.

    Returns:
        ``{format_name: [relative_path, ...]}`` — only formats with ≥1 changed
        file are included.  An empty dict means no IaC file changed.

    Raises:
        GitRefError: If either ref cannot be resolved.
        subprocess.CalledProcessError: On unexpected git failures.
    """
    if iac_format == "all":
        formats_to_check = list(FORMAT_PATTERNS.keys())
    else:
        formats_to_check = [iac_format]

    # Collect all changed files matching any relevant pattern in one git call.
    patterns = _ALL_PATTERNS if iac_format == "all" else FORMAT_PATTERNS.get(iac_format, ("*.tf",))
    all_changed = changed_tf_files(
        base_ref=base_ref,
        head_ref=head_ref,
        repo_dir=repo_dir,
        pattern=patterns,
    )

    if not all_changed:
        return {}

    result: dict[str, list[str]] = {}
    for fmt in formats_to_check:
        fmt_patterns = FORMAT_PATTERNS.get(fmt, ())
        matched = [
            f for f in all_changed
            if any(fnmatch.fnmatch(Path(f).name, p) for p in fmt_patterns)
        ]
        if matched:
            result[fmt] = matched

    return result
