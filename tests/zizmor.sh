#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# Reuse HEAD for a real deletion without creating commits or touching the caller's index.
git clone --quiet --local --no-checkout . "$tmp/repo"
mkdir -p "$tmp/repo/scripts" "$tmp/repo/.github/workflows" "$tmp/bin"
cp -R .githooks "$tmp/repo/"
cp scripts/check-zizmor.sh "$tmp/repo/scripts/"
cd "$tmp/repo"
git reset --quiet
git config --local core.hooksPath .githooks

# The hook must skip these changes even with a failing scanner.
ln -s /usr/bin/false "$tmp/bin/zizmor"
echo text > note.txt
git add note.txt
PATH="$tmp/bin:/usr/bin:/bin" git hook run pre-commit
git rm -qr --cached .github/workflows
PATH="$tmp/bin:/usr/bin:/bin" git hook run pre-commit
git reset --quiet

if [ "${CI:-}" = true ] && ! command -v zizmor >/dev/null 2>&1 &&
    [ ! -x /opt/homebrew/bin/zizmor ] && [ ! -x /usr/local/bin/zizmor ]; then
    echo "Skipping workflow fixtures on CI without zizmor"
    exit 0
fi

workflow=.github/workflows/example.yml
cat > "$tmp/clean.yml" <<'YAML'
name: Example
on: push
permissions: {}
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
YAML
cp "$tmp/clean.yml" "$workflow"
git add "$workflow"
git hook run pre-commit

# The worktree is clean of findings, but the index still grants write-all.
sed 's/permissions: {}/permissions: write-all/' "$tmp/clean.yml" > "$workflow"
git add "$workflow"
cp "$tmp/clean.yml" "$workflow"
if git hook run pre-commit > "$tmp/output" 2>&1; then
    echo "Expected the staged permissions to fail" >&2
    exit 1
fi
grep -q excessive-permissions "$tmp/output" || { cat "$tmp/output" >&2; exit 1; }
echo "All four pre-commit cases passed"
