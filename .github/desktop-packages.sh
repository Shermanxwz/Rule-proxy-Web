#!/usr/bin/env bash
set -euo pipefail
version="$(python3 -c 'from ruleproxy import __version__;print(__version__)')"
mkdir -p dist
python3 -B .github/build_windows_online_package.py dist
linux="RuleProxy-Web-$version-linux-x64.zip"
git archive --format=zip --prefix=RuleProxy-Web/ -o "dist/$linux" HEAD -- \
  README.md README.en.md CHANGELOG.md LICENSE THIRD-PARTY.md ruleproxy web \
  install_runtime.py requirements.txt setup-linux.sh start-linux.sh Run-RuleProxy.py \
  apparmor licenses scripts/setup-linux-apparmor.sh scripts/remove-linux-apparmor.sh
cp README.md README.en.md CHANGELOG.md dist/
(cd dist && for file in *.zip; do sha256sum "$file" > "$file.sha256"; done)
python3 .github/privacy.py dist/*
unzip -q "dist/$linux" -d "$RUNNER_TEMP/desktop"
cd "$RUNNER_TEMP/desktop/RuleProxy-Web"
sh setup-linux.sh
python3 -B "$GITHUB_WORKSPACE/.github/smoke_panel.py" sh start-linux.sh
