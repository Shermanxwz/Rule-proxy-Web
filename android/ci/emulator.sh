#!/usr/bin/env bash
set -euo pipefail
export PATH="$ANDROID_HOME/platform-tools:$ANDROID_HOME/emulator:$PATH"
mkdir -p ci/screens
sudo chmod 666 /dev/kvm
api=${1:-35}
case "$api" in 33|35|recent) ;; *) exit 2;; esac
sdkmanager --list > "$RUNNER_TEMP/available.txt"
# Use the newest supported release with an x86_64 userdebug image. Play
# Store images cannot exercise adb root. Report the actual API in the log.
levels=("$api")
if [[ "$api" == recent ]]; then levels=(37 37.0 36 36.0); fi
image=
for level in "${levels[@]}"; do
  for type in default google_apis; do
    candidate="system-images;android-$level;$type;x86_64"
    if awk -v wanted="$candidate" '$1 == wanted {found=1} END {exit !found}' "$RUNNER_TEMP/available.txt"; then
      image=$candidate
      break 2
    fi
  done
done
[[ -n "$image" ]] || { echo "::error::No compatible Android $api emulator image"; exit 1; }
echo "Using $image"
sdkmanager --install emulator platform-tools "$image" > "$RUNNER_TEMP/sdk.log"
echo no | avdmanager create avd --force --name acceptance --package "$image" --device pixel_6
avd="${ANDROID_AVD_HOME:-$HOME/.android/avd}/acceptance.avd/config.ini"
sed -i -E 's/^hw.lcd.density *=.*/hw.lcd.density=380/;s/^hw.keyboard *=.*/hw.keyboard=yes/' "$avd"
emulator -avd acceptance -no-window -no-boot-anim -no-snapshot -noaudio -no-metrics -gpu swiftshader -accel on -cores 4 -memory 3584 -camera-back none -camera-front none > "$RUNNER_TEMP/emulator.log" 2>&1 &
pid=$!
cleanup() {
  tail -20 "$RUNNER_TEMP/emulator.log"
  adb logcat -d -s RuleProxy AndroidRuntime:E '*:S' | tail -80
  adb emu kill || true
  wait "$pid" || true
}
trap cleanup EXIT
timeout 240 bash -c 'adb wait-for-device; until adb shell getprop sys.boot_completed | grep -q 1; do sleep 2; done' || exit 1
sleep 12
adb shell input keyevent KEYCODE_WAKEUP
adb shell wm dismiss-keyguard
adb shell svc power stayon true
adb shell wm size
adb shell wm density
adb shell settings put secure show_ime_with_hard_keyboard 0
for scale in window_animation_scale transition_animation_scale animator_duration_scale; do adb shell settings put global "$scale" 0; done
adb shell settings put system screen_off_timeout 1800000
adb install -r -g app/build/outputs/apk/debug/app-debug.apk
if [[ "$api" == recent ]]; then
  sdk="$(adb shell getprop ro.build.version.sdk | tr -d '\r')"
  [[ "$sdk" == "${level%%.*}" && "$sdk" -ge 36 ]]
  echo "Fresh Android API $sdk, no previous proxy sessions"
  python3 -u ci/native_root.py --cold-root
  exit 0
fi
if [[ "$api" == 33 ]]; then
  # Exercise Android 13's real package watcher, including older Toybox.
  python3 -u ci/native_root.py --cold-root
  # Exercise Android 13's owner lookup and VPN consent separately.
  # Preserve the API 35 suite's original screenshot names.
  SSL_CERT_FILE="$RUNNER_TEMP/dav.crt" python3 -u ci/app_nodes_vpn.py
  mkdir -p ci/screens/api33
  mv ci/screens/14-*.png ci/screens/api33/
  exit 0
fi
# Validate all three generated configurations with the actual shipped Android executable.
work=/data/local/tmp/ruleproxy-ci
adb shell mkdir -p "$work"
unzip -p app/build/outputs/apk/release/app-release-unsigned.apk lib/x86_64/libmihomo.so > "$RUNNER_TEMP/mihomo"
adb push "$RUNNER_TEMP/mihomo" "$work/mihomo"
adb shell chmod 700 "$work/mihomo"
for mode in TPROXY TUN VPN; do
  adb push "app/build/ci-inputs/$mode.json" "$work/config.yaml"
  adb shell "$work/mihomo" -t -d "$work" -f "$work/config.yaml"
  echo "PASS native configuration $mode"
done
# Collect both independent routing verdicts, also when one fixture fails.
native_status=0
python3 -u ci/native_root.py || native_status=$?
SSL_CERT_FILE="$RUNNER_TEMP/dav.crt" python3 -u ci/app_nodes_vpn.py
if [ "$native_status" != 0 ]; then exit "$native_status"; fi
SSL_CERT_FILE="$RUNNER_TEMP/dav.crt" python3 -u ci/acceptance.py
if [[ "$GITHUB_REF" == "refs/heads/main" && "$GITHUB_EVENT_NAME" != pull_request ]]; then
  adb install --no-incremental -r RuleProxy-*.apk
  # A reboot and two adbd restarts precede the distribution APK check.
  adb shell input keyevent KEYCODE_WAKEUP
  adb shell wm dismiss-keyguard
  adb shell cmd statusbar collapse
  adb shell input keyevent HOME
  adb shell am start -W -n org.ruleproxy.android/org.ruleproxy.MainActivity
  for i in $(seq 1 12); do
    if adb exec-out uiautomator dump /dev/tty > "$RUNNER_TEMP/release.xml" &&
        grep -q 'package="org.ruleproxy.android"' "$RUNNER_TEMP/release.xml" &&
        grep -q 'text="RuleProxy"' "$RUNNER_TEMP/release.xml" &&
        grep -q 'text="导入配置"' "$RUNNER_TEMP/release.xml"; then
      adb exec-out screencap -p > ci/screens/07-signed-release.png
      echo "PASS signed distribution APK installed and opened"
      exit 0
    fi
    sleep 1
  done
  echo "::error::Signed APK did not show its home screen"
  adb exec-out screencap -p > ci/screens/07-signed-failure.png
  adb shell dumpsys activity activities | grep -E 'ResumedActivity|mFocusedApp' || true
  adb shell dumpsys window | grep -E 'mCurrentFocus|mShowingLockscreen|mDreamingLockscreen' || true
  grep -oE '(package|text)="[^"]+"' "$RUNNER_TEMP/release.xml" | sort -u | head -50 || true
  exit 1
fi
