#!/usr/bin/env bash
# ci/github/entrypoint.sh
# GitHub Action entrypoint for TMAC CI.

set -euo pipefail

# ---------------------------------------------------------------------------
# 1. Read inputs
# ---------------------------------------------------------------------------

INPUT_DIR="${TMAC_INPUT_DIR:-.}"
INPUT_FAIL_ON="${TMAC_INPUT_FAIL_ON:-high}"
INPUT_DELTA_ONLY="${TMAC_INPUT_DELTA_ONLY:-true}"
INPUT_COMMENT="${TMAC_INPUT_COMMENT:-true}"
INPUT_REPORT_FORMAT="${TMAC_INPUT_REPORT_FORMAT:-md}"
INPUT_OUTPUT="${TMAC_INPUT_OUTPUT:-}"
INPUT_FORMAT="${TMAC_INPUT_FORMAT:-terraform}"

# ---------------------------------------------------------------------------
# 2. Validate fail-on (R5.14)
# ---------------------------------------------------------------------------

VALID_FAIL_ON="critical high medium low"

fail_on_lower="$(echo "${INPUT_FAIL_ON}" | tr '[:upper:]' '[:lower:]')"

valid_fail_on=false
for v in ${VALID_FAIL_ON}; do
  if [ "${fail_on_lower}" = "${v}" ]; then
    valid_fail_on=true
    break
  fi
done

if [ "${valid_fail_on}" = false ]; then
  echo "Error: invalid value for input 'fail-on': '${INPUT_FAIL_ON}'." \
       "Accepted values: critical, high, medium, low." >&2
  exit 3
fi

# ---------------------------------------------------------------------------
# 3. Validate report-format and map to tmac CLI value (R5.15)
# ---------------------------------------------------------------------------
# Supported values (case-insensitive): Markdown / md → md, html → html, json → json

report_format_lower="$(echo "${INPUT_REPORT_FORMAT}" | tr '[:upper:]' '[:lower:]')"

case "${report_format_lower}" in
  markdown|md)
    REPORT_FMT="md"
    ;;
  html)
    REPORT_FMT="html"
    ;;
  json)
    REPORT_FMT="json"
    ;;
  *)
    echo "Error: invalid value for input 'report-format': '${INPUT_REPORT_FORMAT}'." \
         "Accepted values: md, html, json." >&2
    exit 3
    ;;
esac

# ---------------------------------------------------------------------------
# 4. Validate format input (tmac ci --format handles all values)
# ---------------------------------------------------------------------------

format_lower="$(echo "${INPUT_FORMAT}" | tr '[:upper:]' '[:lower:]')"

# Map aliases to the values accepted by `tmac ci --format`.
case "${format_lower}" in
  all) CLI_FORMAT="all" ;;
  terraform|tf|tofu|opentofu) CLI_FORMAT="terraform" ;;
  cloudformation|cfn) CLI_FORMAT="cfn" ;;
  kubernetes|k8s) CLI_FORMAT="k8s" ;;
  bicep|arm|azure) CLI_FORMAT="bicep" ;;
  compose|docker-compose|dockercompose) CLI_FORMAT="compose" ;;
  *)
    echo "Error: invalid value for input 'format': '${INPUT_FORMAT}'." \
         "Accepted values: all (recommended), terraform, cfn, k8s, bicep, compose." >&2
    exit 3
    ;;
esac

# ---------------------------------------------------------------------------
# 5. Determine output path (R5.7)
# ---------------------------------------------------------------------------

if [ -n "${INPUT_OUTPUT}" ]; then
  OUTPUT_PATH="${INPUT_OUTPUT}"
else
  # Default workspace output location: workspace root with standard extension
  case "${REPORT_FMT}" in
    md)   OUTPUT_PATH="${GITHUB_WORKSPACE:-$(pwd)}/tmac-report.md"   ;;
    html) OUTPUT_PATH="${GITHUB_WORKSPACE:-$(pwd)}/tmac-report.html" ;;
    json) OUTPUT_PATH="${GITHUB_WORKSPACE:-$(pwd)}/tmac-report.json" ;;
    *)    OUTPUT_PATH="${GITHUB_WORKSPACE:-$(pwd)}/tmac-report.md"   ;;
  esac
fi

# ---------------------------------------------------------------------------
# 6. Build delta-only / comment flags
# ---------------------------------------------------------------------------

delta_only_lower="$(echo "${INPUT_DELTA_ONLY}" | tr '[:upper:]' '[:lower:]')"
comment_lower="$(echo "${INPUT_COMMENT}" | tr '[:upper:]' '[:lower:]')"

if [ "${delta_only_lower}" = "true" ]; then
  DELTA_FLAG="--delta-only"
else
  DELTA_FLAG="--no-delta-only"
fi

# Determine whether to publish a PR comment (R5.8, R5.9):
# Publish only when on a pull_request event AND comment input is enabled.
EVENT_NAME="${GITHUB_EVENT_NAME:-}"

if [ "${comment_lower}" = "true" ] && [ "${EVENT_NAME}" = "pull_request" ]; then
  COMMENT_FLAG="--comment"
else
  # Not a PR event or comment disabled → skip publishing (R5.9)
  COMMENT_FLAG="--no-comment"
fi

# ---------------------------------------------------------------------------
# 7. Build base/head refs for delta mode
# ---------------------------------------------------------------------------

# An array keeps each ref a single argument, whatever the branch name contains.
REF_ARGS=()

if [ "${delta_only_lower}" = "true" ]; then
  if [ -n "${GITHUB_BASE_REF:-}" ]; then
    # A PR checkout is detached: branches exist only as origin/<name>, and the
    # commit being scanned is HEAD.
    BASE_REF="${GITHUB_BASE_REF}"
    if ! git -C "${INPUT_DIR}" rev-parse --verify --quiet "${BASE_REF}" >/dev/null 2>&1 &&
       git -C "${INPUT_DIR}" rev-parse --verify --quiet "origin/${BASE_REF}" >/dev/null 2>&1; then
      BASE_REF="origin/${BASE_REF}"
    fi
    HEAD_SHA="$(git -C "${INPUT_DIR}" rev-parse --verify --quiet HEAD 2>/dev/null || echo HEAD)"
    REF_ARGS+=("--base-ref=${BASE_REF}" "--head-ref=${HEAD_SHA}")
  elif [ -n "${EVENT_NAME}" ] && [ "${EVENT_NAME}" != "pull_request" ]; then
    # push, schedule, ...: there is no PR diff, so scan everything.
    echo "No pull request base ref for event '${EVENT_NAME}': running a full scan." >&2
    DELTA_FLAG="--no-delta-only"
  fi
fi

# ---------------------------------------------------------------------------
# 8. Invoke tmac ci with --format for all IaC types (full delta + comment)
# ---------------------------------------------------------------------------

set +e

tmac ci \
  --format "${CLI_FORMAT}" \
  --dir "${INPUT_DIR}" \
  --fail-on "${fail_on_lower}" \
  --report "${REPORT_FMT}" \
  --output "${OUTPUT_PATH}" \
  ${DELTA_FLAG} \
  ${COMMENT_FLAG} \
  ${REF_ARGS[@]+"${REF_ARGS[@]}"} \
  --platform github

TMAC_EXIT=$?

set -e

# Propagate the exit code unchanged
exit ${TMAC_EXIT}
