#!/usr/bin/env bash
set -euo pipefail
dest=app/build/generated/runtime
mkdir -p "$dest/assets"
cp LICENSE LICENSE-APACHE-2.0 NOTICE.md "$dest/assets/"
hev=hevtun/src/main/jni/hev-socks5-tunnel
for part in "$hev" "$hev/src/core" "$hev"/third-part/{hev-task-system,yaml,lwip}; do
  for license in "$part"/{LICENSE,LICENSE.txt,LICENSE.md,COPYING,COPYING.txt}; do
    if [[ -f "$license" ]]; then
      printf '\n## %s\n\n' "$(basename "$part")" >> "$dest/assets/NOTICE.md"
      cat "$license" >> "$dest/assets/NOTICE.md"
      break
    fi
  done
done
fetch_core() {
  local abi="$1" arch="$2" sha="$3" file="$dest/$1.gz"
  mkdir -p "$dest/jni/$abi"
  curl --retry 4 --retry-all-errors -fsSL "https://github.com/MetaCubeX/mihomo/releases/download/v1.19.35/mihomo-android-$arch-v1.19.35.gz" -o "$file"
  echo "$sha  $file" | sha256sum -c
  gzip -dc "$file" > "$dest/jni/$abi/libmihomo.so"
  readelf -lW "$dest/jni/$abi/libmihomo.so" | grep LOAD
}
fetch_core arm64-v8a arm64-v8 e4392f29e9f9858772570c5bac5e5e21d64e8cd7794759c2fdffad17a3201824
fetch_core x86_64 amd64 b1ebbd021eef483d04395cd51178ac2e875f31aeabb6325fbcc9bed852f21692
# Hosted runners can share an anonymous GitHub API quota. Authenticate only
# this metadata request. Release downloads never receive the workflow token.
headers=()
if [[ -n "${GH_TOKEN:-}" ]]; then headers=(-H "Authorization: Bearer $GH_TOKEN"); fi
curl -fsS --retry 4 --retry-all-errors "${headers[@]}" https://api.github.com/repos/MetaCubeX/meta-rules-dat/releases/latest -o "$dest/geo.json"
for name in geoip.dat geosite.dat country.mmdb GeoLite2-ASN.mmdb; do
  url=$(jq -er --arg name "$name" '.assets[]|select(.name==$name)|.browser_download_url' "$dest/geo.json")
  sha=$(jq -er --arg name "$name" '.assets[]|select(.name==$name)|.digest|split(":")[1]' "$dest/geo.json")
  [[ "$url" == https://github.com/MetaCubeX/meta-rules-dat/releases/download/*/"$name" ]]
  curl -fsSL --retry 4 --retry-all-errors "$url" -o "$dest/assets/$name"
  echo "$sha  $dest/assets/$name" | sha256sum -c
done
