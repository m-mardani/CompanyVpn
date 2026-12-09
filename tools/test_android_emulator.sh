#!/usr/bin/env bash
# Keep diagnostics before android-emulator-runner tears down the test device.
set -u
mkdir -p release-artifacts
adb shell settings put global private_dns_mode off
adb logcat -c
result=1
for attempt in 1 2 3; do
    (cd android && gradle --no-daemon :app:connectedDebugAndroidTest) 2>&1 | tee "release-artifacts/device-test-${attempt}.log"
    result=${PIPESTATUS[0]}
    if [ "$result" -eq 0 ]; then break; fi
    if ! grep -Eq 'Received status code 429|Could not download.*jar|Connection reset|Read timed out' "release-artifacts/device-test-${attempt}.log"; then break; fi
    if [ "$attempt" -lt 3 ]; then sleep 10; fi
done
timeout 15s adb logcat -d > release-artifacts/emulator-logcat.txt 2>&1 || true
grep 'CompanyConnect:' release-artifacts/emulator-logcat.txt || true
timeout 15s adb shell dumpsys connectivity > release-artifacts/emulator-connectivity.txt 2>&1 || true
timeout 15s adb shell dumpsys activity services io.github.companyvpn > release-artifacts/emulator-service.txt 2>&1 || true
timeout 15s adb exec-out screencap -p > release-artifacts/android-screen.png 2>/dev/null || true
exit "$result"
