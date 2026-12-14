# Building and publishing a release

The [Native packages workflow](../.github/workflows/build.yml) builds on the target operating systems. Start it manually from GitHub Actions, with desktop and/or Android enabled. Tag pushes matching `v*` also build packages. The workflow produces artifacts; it does not publish or sign an Android release automatically.

## Desktop

Each runner runs the portable transport tests, interface tests and credential migration tests. A disposable hosted runner also activates the real virtual adapter and exercises device routing through loopback SSH fixtures. Never run this machine-wide check on a workstation. It then freezes the app, exercises a disposable two-hop SSH route through the bundled backend and builds an installer. The final DEB is extracted and checked, both DMGs are mounted and checked, and the Windows installer is installed, checked and uninstalled on its runner. Each desktop job then repeats the traffic check using the packaged routing helper with a synthetic non-loopback SSH route exception. It interrupts the first SSH connection and requires a working request after automatic reconnection.

Download the artifacts from a successful run:

- `ubuntu-amd64`: DEB for Ubuntu 22.04 and later.
- `windows-x64`: per-user Inno Setup installer.
- `macos-arm64`: Apple Silicon DMG.
- `macos-x64`: Intel DMG, with statically linked OpenSSL in the cryptography extension.

Both `smoke-report.json` and `installed-smoke.json` must report `status: ok` and `bundled_two_hop_http: true`.

Desktop builds include Python and Qt. The current release has no Windows commercial signature or Apple notarization. macOS bundles use ad-hoc signatures, verified during the build. Keep that limitation clear in release notes.

## Android

The Android job builds the pinned HEV engine and its pinned submodules for ARM64, ARMv7 and x86_64, compiles the APK, runs protocol unit tests and lint, then runs an Android emulator against a disposable four-hop SSH route. Device tests must pass for TCP by IP, mapped DNS, UDP echo, disabled UDP and disconnection. Both a rejected password and a server disconnect for excessive authentication failures must stop automatic retries. The emulator wrapper preserves logs before stopping the emulator and retries only transient dependency download failures.

The disposable relay fixture supplies an IPv6-first hostname with a reachable IPv4 destination. Verify that TCP forwarding for this hostname succeeds alongside the regular private-name and UDP checks.

The release artifact is deliberately **unsigned**. Signing keys never enter CI, Git or a public artifact. Keep the maintainer's Android keystore and its password in private, backed-up storage outside the checkout. Losing that key prevents compatible in-place updates to already installed APKs.

Check alignment before signing with Android build-tools 35 or newer:

```bash
zipalign -c -P 16 -v 4 CompanyConnect-0.4.0-android-unsigned.apk
```

Set `APK_KEYSTORE` to your private keystore path. Read the password without echoing it:

```bash
read -rsp 'Keystore password: ' APK_STOREPASS
export APK_STOREPASS
apksigner sign --ks "$APK_KEYSTORE" --ks-pass env:APK_STOREPASS \
  --v4-signing-enabled false \
  --out CompanyConnect-0.4.0-android.apk \
  CompanyConnect-0.4.0-android-unsigned.apk
unset APK_STOREPASS
apksigner verify --verbose --print-certs CompanyConnect-0.4.0-android.apk
```

Verify the certificate fingerprint against the previous release before distributing updates. Inspect every native library for 16 KB ELF and APK entry alignment. No unsigned APK, debug APK, deployment credentials, signing key or password file belongs in the published release.

## Publish

1. Require successful native builds and device tests. Inspect the reports and their source commit IDs.
2. Collect the four desktop installers and the signed Android APK.
3. Generate `SHA256SUMS.txt` and a build/test manifest identifying the source revisions, workflow run URLs and signing certificate fingerprint.
4. Prepare a draft GitHub release with those files and clear installation instructions.
5. Verify uploaded asset sizes and SHA-256 digests, then publish the release.

Describe the default device VPN, the optional desktop proxy mode and the UDP requirement. Existing users must enable Relay UDP explicitly. It runs a temporary Python command through the final SSH account. When unavailable, other UDP stays blocked. ICMP is unsupported. Distinguish emulator checks from physical-device testing.

Fresh configuration, documentation screenshots and fixtures must remain free of deployment-specific accounts, addresses, URLs and credentials. Never use a maintainer's real route to test a release.
