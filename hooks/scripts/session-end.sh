#!/usr/bin/env bash
# Tortoise 0-token Copilot CLI sessionEnd hook (Bash / WSL / macOS / Linux).
# NEVER invokes Copilot or any external API — indexes local friction signals in <200ms.
set -euo pipefail

payload="$(cat || true)"

if command -v tortoise >/dev/null 2>&1; then
  printf '%s' "$payload" | tortoise hook-ingest --quiet || true
elif command -v python3 >/dev/null 2>&1; then
  printf '%s' "$payload" | python3 -m tortoise hook-ingest --quiet || true
fi

exit 0
