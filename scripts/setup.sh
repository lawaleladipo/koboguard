#!/usr/bin/env bash
# KòbòGuard One-Command Session Bootstrap & Sensor Verification (Harness Engineering 5/5)
set -euo pipefail

cd "$(dirname "$0")/.."

echo "==> [1/3] Running Structural Harness & Docker Hardening Sensors..."
npm run harness:lint

echo "==> [2/3] Running TypeScript Strict Typecheck..."
npm run typecheck

echo "==> [3/3] Running Unit, Adversarial & Golden AI Evals Suite..."
npm test

echo "==> Ready! Start local server with: npm run start -- --port 3005 (or docker compose up -d --build)"
