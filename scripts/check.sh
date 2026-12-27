#!/usr/bin/env bash
# Use the same Development commands as the release checks in both READMEs.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
exec .claude/skills/release-new-version/scripts/run-checks
