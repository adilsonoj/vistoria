#!/usr/bin/env bash
# Sobe o laboratório, roda os testes de aceite e sempre desmonta no fim.
set -euo pipefail
cd "$(dirname "$0")/.."
bash lab/preparar.sh
trap 'docker compose -f lab/docker-compose.yml down -v --remove-orphans >/dev/null 2>&1' EXIT
if ! docker compose -f lab/docker-compose.yml up -d --wait; then
  echo "O laboratório não subiu. Kernel: $(uname -r). Logs dos contêineres:" >&2
  docker compose -f lab/docker-compose.yml ps -a >&2 || true
  docker compose -f lab/docker-compose.yml logs --no-color --tail 40 >&2 || true
  exit 1
fi
pnpm exec vitest run --dir test/lab "$@"
