#!/usr/bin/env bash
set -euo pipefail
tools="$ANDROID_HOME/build-tools/37.0.0"
"$tools/zipalign" -c -P 16 -v 4 "$1" | tail -1
unzip -Z1 "$1" | grep '^lib/' | sort
for abi in arm64-v8a x86_64; do
  for lib in mihomo asteriskd hev-socks5-tunnel; do
    unzip -p "$1" "lib/$abi/lib$lib.so" > "$RUNNER_TEMP/elf"
    readelf -lW "$RUNNER_TEMP/elf" | gawk '/LOAD/{n++; if (strtonum($NF)<16384) exit 1} END{if(!n)exit 1}'
  done
done
