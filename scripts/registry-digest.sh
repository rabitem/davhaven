#!/usr/bin/env bash
# A freshly pushed tag can briefly be unreadable. Retry only failed reads. The caller checks
# the first successful result against both the push and the tested image before dispatch.
set -euo pipefail

read_digest() {
  local tag="$1" delay digest
  for delay in 0 1 2 4 8; do
    if ((delay)); then sleep "$delay"; fi
    if digest="$(docker buildx imagetools inspect "$tag" --format '{{.Manifest.Digest}}')"; then
      printf '%s\n' "$digest"
      return 0
    fi
  done
  echo "Could not read $tag after five attempts" >&2
  return 1
}

self_test() {
  local dir
  dir="$(mktemp -d)"
  trap 'rm -f "$dir/reads" "$dir/result"; rmdir "$dir"' RETURN
  sleep() { :; }
  docker() {
    echo read >> "$dir/reads"
    if (( $(wc -l < "$dir/reads") <= failures )); then
      echo partial
      return 1
    fi
    echo first-result
  }
  local failures=2
  read_digest example > "$dir/result"
  [[ "$(cat "$dir/result")" == first-result && "$(wc -l < "$dir/reads")" -eq 3 ]] || exit 1
  : > "$dir/reads"
  failures=5
  if read_digest example > "$dir/result" 2>/dev/null; then exit 1; fi
  [[ ! -s "$dir/result" && "$(wc -l < "$dir/reads")" -eq 5 ]] || exit 1
  echo "registry digest self-test passed"
}

if [[ "$1" == --self-test ]]; then self_test; else read_digest "$1"; fi
