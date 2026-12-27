#!/bin/sh
# Run zizmor against GitHub Actions workflows and composite actions.
#
# Modes:
#   scripts/check-zizmor.sh           Audit .github/workflows and .github/actions in the repo.
#                                     Used by local tests. Fails if zizmor is missing locally;
#                                     skips only when CI=true and zizmor is not installed on the runner
#                                     (dedicated zizmor CI job enforces it with SHA256 verification).
#   scripts/check-zizmor.sh --staged  Pre-commit mode: run only when staged changes add or modify
#                                     workflows, composite actions, or zizmor config. Audits the
#                                     exact staged blobs in an isolated temp directory.
set -eu

STAGED=0
REQUIRE=0
for arg in "$@"; do
  case "$arg" in
    --staged) STAGED=1 ;;
    --require) REQUIRE=1 ;;
    *)
      echo "usage: $0 [--staged] [--require]" >&2
      exit 2
      ;;
  esac
done

if [ "$STAGED" -eq 1 ]; then
  repo_root=$(git rev-parse --show-toplevel)
else
  repo_root=$(git rev-parse --show-toplevel 2>/dev/null || pwd)
fi
cd "$repo_root"

find_zizmor() {
  if command -v zizmor >/dev/null 2>&1; then
    command -v zizmor
    return 0
  fi
  for candidate in /opt/homebrew/bin/zizmor /usr/local/bin/zizmor; do
    if [ -x "$candidate" ]; then
      printf '%s\n' "$candidate"
      return 0
    fi
  done
  return 1
}

run_zizmor() {
  zizmor_bin=$1
  shift
  "$zizmor_bin" --offline --strict-collection --min-severity medium --pedantic --no-progress "$@"
}

if [ "$STAGED" -eq 1 ]; then
  tmp_dir=$(mktemp -d "${TMPDIR:-/tmp}/zizmor-staged.XXXXXX")
  trap 'rm -rf "$tmp_dir"' EXIT INT TERM

  targets_file="$tmp_dir/.targets"
  : > "$targets_file"
  audit_all=0

  git -c core.quotepath=false diff --cached --name-only --diff-filter=ACMR -- \
    .github/workflows .github/actions .github/zizmor.yml .github/zizmor.yaml zizmor.yml zizmor.yaml \
    > "$tmp_dir/.staged"

  while IFS= read -r path; do
    [ -n "$path" ] || continue
    case "$path" in
      .github/workflows/*.yml|.github/workflows/*.yaml)
        printf '%s\n' "$path" >> "$targets_file"
        ;;
      .github/actions/*|.github/zizmor.yml|.github/zizmor.yaml|zizmor.yml|zizmor.yaml)
        audit_all=1
        ;;
    esac
  done < "$tmp_dir/.staged"

  if [ "$audit_all" -eq 0 ] && [ ! -s "$targets_file" ]; then
    exit 0
  fi

  zizmor_bin=$(find_zizmor || true)
  if [ -z "$zizmor_bin" ]; then
    echo "pre-commit: zizmor not found on PATH; install with: brew install zizmor" >&2
    exit 127
  fi

  stage_root="$tmp_dir/tree"
  mkdir -p "$stage_root"
  git ls-files --cached -z -- \
    .github/workflows .github/actions .github/zizmor.yml .github/zizmor.yaml zizmor.yml zizmor.yaml \
    > "$tmp_dir/.files"
  git checkout-index --stdin -z --prefix="$stage_root/" < "$tmp_dir/.files"

  cd "$stage_root"
  if [ "$audit_all" -eq 1 ]; then
    set --
    [ -d .github/workflows ] && set -- "$@" .github/workflows
    [ -d .github/actions ] && set -- "$@" .github/actions
    [ "$#" -gt 0 ] || exit 0
    run_zizmor "$zizmor_bin" "$@"
    exit $?
  fi

  status=0
  while IFS= read -r target; do
    [ -n "$target" ] || continue
    if ! run_zizmor "$zizmor_bin" "$target"; then
      status=1
    fi
  done < "$targets_file"
  exit "$status"
fi

# Full repo mode (local tests / scripts/check)
set --
[ -d .github/workflows ] && set -- "$@" .github/workflows
[ -d .github/actions ] && set -- "$@" .github/actions
[ "$#" -gt 0 ] || exit 0

zizmor_bin=$(find_zizmor || true)
if [ -z "$zizmor_bin" ]; then
  if [ "${CI:-}" = "true" ] && [ "$REQUIRE" -eq 0 ]; then
    echo "zizmor: not installed in CI unit-test runner; skipping (enforced by dedicated zizmor CI job)" >&2
    exit 0
  fi
  echo "zizmor: not found on PATH; install with: brew install zizmor" >&2
  exit 127
fi

run_zizmor "$zizmor_bin" "$@"
