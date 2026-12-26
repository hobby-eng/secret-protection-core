#!/usr/bin/env bash
# wine-runner.sh PROGRAM ARGS...: headless Wine run in a disposable prefix, WINE_TIME seconds max.
set -euo pipefail
export WINEPREFIX=${WINEPREFIX:-${TMPDIR:-/tmp}/kimi-aud088-wineprefix}
export WINEDEBUG=${WINEDEBUG:--all}
export WINEDLLOVERRIDES="winedbg.exe=d;mscoree=;mshtml="
unset DISPLAY WAYLAND_DISPLAY
exec timeout "${WINE_TIME:-180}" wine "$@"
