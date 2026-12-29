#!/usr/bin/env bash
# Sobe o laboratório, roda os testes de aceite e sempre desmonta no fim.
set -euo pipefail
cd "$(dirname "$0")/.."
bash lab/preparar.sh
trap 'docker compose -f lab/docker-compose.yml down -v --remove-orphans >/dev/null 2>&1' EXIT
docker compose -f lab/docker-compose.yml up -d --wait
pnpm exec vitest run --dir test/lab "$@"
