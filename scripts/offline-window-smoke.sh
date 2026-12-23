#!/usr/bin/env bash
# Explicitly opt-in runtime smoke for an artifact you built or trust, in disposable Linux CI.
# This is NOT safe to run on untrusted downloaded AppImages. Network namespaces are
# not a complete sandbox. Never use it on a workstation with sensitive files.
set -euo pipefail
[[ $# == 3 && $EUID != 0 ]] || { echo 'Usage: offline-window-smoke.sh TRUSTED_APPIMAGE EXACT_WINDOW_TITLE LOG' >&2; exit 2; }
app=$(realpath -- "$1")
title=$2
log=$(realpath -m -- "$3")
[[ -x $app && -n $title ]] || exit 2
profile=$(mktemp -d)
pid=''
cleanup() { if [[ -n $pid ]]; then kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi; rm -rf -- "$profile"; }
trap cleanup EXIT
export HOME="$profile" XDG_CONFIG_HOME="$profile/config" XDG_CACHE_HOME="$profile/cache" XDG_DATA_HOME="$profile/data" XDG_RUNTIME_DIR="$profile/runtime"
mkdir -p "$XDG_CONFIG_HOME" "$XDG_CACHE_HOME" "$XDG_DATA_HOME" "$XDG_RUNTIME_DIR"
chmod 700 "$XDG_RUNTIME_DIR"
export APPIMAGE_EXTRACT_AND_RUN=1
"$app" > "$log" 2>&1 & pid=$!
find_window() {
  local w
  while IFS= read -r w; do
    if [[ $(xdotool getwindowname "$w" 2>/dev/null || true) == "$title" ]]; then printf '%s\n' "$w"; return 0; fi
  done < <(xdotool search --onlyvisible --name '.' 2>/dev/null || true)
  return 1
}
for ((i=0; i<60; i++)); do
  if ! kill -0 "$pid" 2>/dev/null; then echo 'Exited before window opened' >&2; exit 1; fi
  if window=$(find_window); then
    sleep 2
    kill -0 "$pid"
    find_window >/dev/null
    xdotool getwindowgeometry "$window"
    echo 'PASS: named visible window remained open'; exit 0
  fi
  sleep 1
done
echo 'Timed out waiting for visible window; see log' >&2; exit 1
