#!/bin/sh
# Starts the Tok234 voice server. Used by hand and by the launchd job (com.koboguard.tok234.plist).
# Stays on 127.0.0.1; see README.md before exposing it anywhere.
cd "$(dirname "$0")" || exit 1
exec ./.venv/bin/python server.py --model-dir ./model/tok234-int8 --port "${TOK234_PORT:-8765}" --threads "${TOK234_THREADS:-4}"
