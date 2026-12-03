#!/bin/sh
set -e

if [ "$(id -u)" = "0" ]; then
  backend=$(printf '%s' "${STORAGE_BACKEND:-sqlite}" | tr '[:upper:]' '[:lower:]')
  if [ -z "$backend" ] || [ "$backend" = "sqlite" ]; then
    mkdir -p /app/data
    chown -R bun:bun /app/data
  fi
  exec setpriv --reuid=bun --regid=bun --init-groups "$@"
fi

exec "$@"
