#!/usr/bin/env bash
set -euo pipefail
export PATH="$ANDROID_HOME/platform-tools:$ANDROID_HOME/emulator:$PATH"
mkdir -p ci/screens
sudo chmod 666 /dev/kvm
image='system-images;android-35;google_apis;x86_64'
sdkmanager --install emulator platform-tools "$image" > "$RUNNER_TEMP/sdk.log"
echo no | avdmanager create avd --force --name acceptance --package "$image" --device pixel_6
emulator -avd acceptance -no-window -no-boot-anim -no-snapshot -noaudio -no-metrics -gpu swiftshader -accel on -cores 2 -memory 3072 -camera-back none -camera-front none > "$RUNNER_TEMP/emulator.log" 2>&1 &
pid=$!
cleanup() {
  tail -20 "$RUNNER_TEMP/emulator.log"
  adb logcat -d -s RuleProxy AndroidRuntime '*:S' | tail -80
  adb emu kill || true
}
trap cleanup EXIT
timeout 240 bash -c 'adb wait-for-device; until adb shell getprop sys.boot_completed | grep -q 1; do sleep 2; done' || exit 1
adb shell input keyevent 82
adb shell wm size 1080x2400
adb shell wm density 380
for scale in window_animation_scale transition_animation_scale animator_duration_scale; do adb shell settings put global "$scale" 0; done
adb shell settings put system screen_off_timeout 1800000
adb install -r -g app/build/outputs/apk/debug/app-debug.apk
SSL_CERT_FILE="$RUNNER_TEMP/dav.crt" python3 -u ci/acceptance.py
