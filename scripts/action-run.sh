#!/usr/bin/env bash
set -euo pipefail
ACTION_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export PYTHONPATH="${ACTION_DIR}/src:${PYTHONPATH:-}"
TARGET="${INPUT_PATH:-.}"
IN_FMT="${INPUT_FORMAT:-auto}"
FAIL_ON="${INPUT_FAIL_ON:-error}"
if [[ "${FAIL_ON}" == "never" ]]; then
  FAIL_ON="none"
fi
ARGS=(audit "${TARGET}" --input-format "${IN_FMT}" --fail-on "${FAIL_ON}")
if [[ -n "${INPUT_BASELINE:-}" ]]; then
  ARGS+=(--baseline "${INPUT_BASELINE}")
fi
SARIF_FILE="${INPUT_SARIF_FILE:-}"
if [[ -n "${SARIF_FILE}" ]]; then
  python3 -m remmap_dns_audit "${ARGS[@]}" --format sarif --output "${SARIF_FILE}"
  python3 -m remmap_dns_audit "${ARGS[@]}"
else
  python3 -m remmap_dns_audit "${ARGS[@]}"
fi
