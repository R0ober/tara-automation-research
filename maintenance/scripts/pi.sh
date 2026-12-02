#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

PROVIDER_OVERRIDE="${TARA_MAINTENANCE_PROVIDER:-}"
MODEL_OVERRIDE="${TARA_MAINTENANCE_MODEL:-}"

if [[ -f .env ]]; then
  set -a
  # shellcheck disable=SC1091
  source .env
  set +a
fi

if [[ -n "$PROVIDER_OVERRIDE" ]]; then
  TARA_MAINTENANCE_PROVIDER="$PROVIDER_OVERRIDE"
fi
if [[ -n "$MODEL_OVERRIDE" ]]; then
  TARA_MAINTENANCE_MODEL="$MODEL_OVERRIDE"
fi

PROVIDER_ARGS=()
if [[ -n "${TARA_MAINTENANCE_PROVIDER:-}" ]]; then
  PROVIDER_ARGS=(--provider "$TARA_MAINTENANCE_PROVIDER")
fi

MODEL_ARGS=()
if [[ -n "${TARA_MAINTENANCE_MODEL:-}" ]]; then
  MODEL_ARGS=(--model "$TARA_MAINTENANCE_MODEL")
fi

PI_BIN="${PI_BIN:-}"
if [[ -n "$PI_BIN" ]]; then
  exec "$PI_BIN" --approve "${PROVIDER_ARGS[@]}" "${MODEL_ARGS[@]}" "$@"
fi

exec npx --yes @earendil-works/pi-coding-agent@1.5.2 --approve "${PROVIDER_ARGS[@]}" "${MODEL_ARGS[@]}" "$@"
