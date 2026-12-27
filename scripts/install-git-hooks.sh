#!/bin/sh
set -eu
cd "$(dirname "$0")/.."

hooks=$(git rev-parse --git-path hooks)
[ "$hooks" != .githooks ] || exit 0
if git config --get core.hooksPath >/dev/null; then
    echo "core.hooksPath already points to $hooks. Keep it and chain .githooks/pre-commit." >&2
    exit 1
fi
for hook in "$hooks"/*; do
    case "$hook" in *.sample) continue ;; esac
    if [ -f "$hook" ] && [ -x "$hook" ]; then
        echo "Existing hook at $hook. Keep it and chain .githooks/pre-commit." >&2
        exit 1
    fi
done
git config --local core.hooksPath .githooks
