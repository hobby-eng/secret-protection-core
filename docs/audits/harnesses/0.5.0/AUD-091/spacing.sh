#!/usr/bin/env bash
set -eu
case "$(basename "$1")" in
    worker-*) echo "Cooling for 25 s before starting the worker binary."; sleep 25 ;;
esac
exec "$@"
