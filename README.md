<p align="center">
  <img src="icon.svg" width="76" alt="Company Connect icon">
</p>

<h1 align="center">CompanyVpn</h1>

<p align="center">
  <strong>Company Connect for desktop & Android</strong><br>
  A simple connection switch for reaching your workspace through an SSH route.
</p>

![Company Connect connection route](docs/images/connection-route.png)

Build a route through one or more SSH servers, click **Connect**, and open your internal sites in a dedicated browser. Disconnecting closes every SSH connection in the route.

**Fresh installations start empty.** There are no preconfigured accounts, server addresses or internal websites. Screenshots use documentation-only IP addresses and reserved example domains.

[Installation](#installation) · [First connection](#first-connection) · [How it works](#how-it-works) · [Privacy](#privacy-and-local-storage) · [Troubleshooting](#troubleshooting) · [Development](#development)

## Features

- **An ordered server route:** add, remove, rename and reorder SSH servers. Direct single-server connections work too.
- **One connection switch:** connect, cancel an attempt or disconnect the whole route. Opening the desktop app again restores its existing window and keeps the current connection.
- **Optional password storage:** remember credentials in your system keyring, or enter them for the current session.
- **Automatic reconnection:** rebuild the route after a network interruption. Authentication failures and changed host keys stop the attempt.
- **A separate company browser:** open Keycloak, Swagger or another internal website using a dedicated Chrome/Chromium profile.
- **Local configuration:** your usual browser settings and global proxy configuration remain unchanged.
- **Readable connection activity:** see the current step and errors with passwords redacted.

## Download an installer

Open [GitHub Releases](https://github.com/m-mardani/CompanyVpn/releases/latest) and select the package for your device. Installers include their runtime; Python, Java, Git and OpenSSH do not need to be installed separately.

| Platform | Package | Minimum system |
| --- | --- | --- |
| Android | `CompanyConnect-0.2.0-android.apk` | Android 10+, ARM64, ARMv7 or x86_64 |
| Windows | `CompanyConnect-0.2.0-windows-x64-setup.exe` | Windows 10/11, x64 |
| macOS / Apple Silicon | `CompanyConnect-0.2.0-macos-arm64.dmg` | macOS 13+, M-series Mac |
| macOS / Intel | `CompanyConnect-0.2.0-macos-x64.dmg` | macOS 13+, Intel Mac |
| Ubuntu | `CompanyConnect-0.2.0-ubuntu-amd64.deb` | Ubuntu 22.04+, x86_64 desktop |

- **Windows:** run the installer as your normal user. It installs per user and has an uninstaller. This release has no commercial code-signing certificate, so Windows may show an unknown-publisher warning.
- **macOS:** open the DMG and drag Company Connect to Applications. This release is ad-hoc signed, without Apple notarization. If Gatekeeper blocks it, review the download and use **System Settings → Privacy & Security → Open Anyway**.
- **Ubuntu:** run `sudo apt install ./CompanyConnect-0.2.0-ubuntu-amd64.deb`, then launch Company Connect from Applications. A desktop keyring is needed only to remember passwords.
- **Android:** download the APK to your device and allow installation from the browser/file manager when Android asks. The APK uses a normal Android release signature. Enter the route, tap Connect and approve Android's VPN prompt. Use Disconnect in the app or notification to stop it. Android's system VPN settings also allow revoking access.

Compare downloaded files with `SHA256SUMS.txt` in the same release. Builds run on native GitHub runners; release notes link to the build and test evidence.

**Desktop traffic:** the dedicated Chrome/Chromium/Edge browser and clients configured for SOCKS5 use the route. Desktop packages do not change global routing.

**Android traffic:** the VPN covers the entire phone's TCP traffic and DNS. DNS names are mapped locally and resolved by the final SSH server. General UDP, QUIC, gaming/voice UDP and ICMP are not relayed; they do not bypass the active tunnel. Apps that support TCP fallback can use it. Android Private DNS should be set to **Automatic** or **Off** for private company names. The final SSH server must be able to reach all destinations you want to use, including public websites when needed. This release does not support Android always-on VPN; start and stop it explicitly. Routes remain in place while reconnecting and are removed after disconnecting or stopping the service.

## Requirements (running from source)

| Component | Requirement |
| --- | --- |
| Operating system | Linux, Windows or macOS desktop |
| Python | Python 3.10+ with PySide6 Widgets |
| Git | A client with SHA-256 repository support; this GitHub repository uses SHA-256 |
| SSH backend | AsyncSSH in packaged apps and Windows/macOS; OpenSSH `/usr/bin/ssh` in Linux source mode |
| Password storage | OS keyring: Windows Credential Manager, macOS Keychain, or Linux Secret Service |
| Browser | Google Chrome, Chromium or Microsoft Edge |
| Server access | An SSH account on each server, with TCP forwarding permitted |

The Linux source app has been exercised on **Ubuntu 26.04, Python 3.14 and Qt 6.10.2**. Packaged apps use an in-process AsyncSSH backend on each desktop OS. Other Linux setups may need different package names.

Password sign-in and password-style keyboard-interactive prompts are supported. SSH keys, MFA codes and interactive remote `sudo` prompts are not automated by this version. Do not enter `sudo ssh` as a server: each hop has its own host, port and SSH account.

## Installation

### 1. Install the system components

On Ubuntu/Debian:

```bash
sudo apt update
sudo apt install git openssh-client python3 python3-venv \
  python3-gi gir1.2-secret-1 gnome-keyring
```

Use your normal desktop session so the app can reach the session D-Bus and keyring. Install Google Chrome or your distribution's Chromium package separately. Chrome is the browser used for the integration checks; sandboxed browser packages may need additional filesystem access for the dedicated profile.

### 2. Clone and prepare Python

```bash
git clone https://github.com/m-mardani/CompanyVpn.git
cd CompanyVpn

python3 -m venv --system-site-packages .venv
.venv/bin/python -m pip install -r requirements.txt
```

`--system-site-packages` makes the distribution's PyGObject/libsecret bindings available inside the environment. Qt's Python packages are declared in [`requirements.txt`](requirements.txt).

If cloning or pushing reports a hash-algorithm mismatch, use a current Git client and clone the repository again. A separately initialized local repository must use the same object format. See [GitHub's hash-algorithm guidance](https://docs.github.com/en/get-started/using-git/pushing-commits-to-a-remote-repository#dealing-with-hash-algorithm-mismatch-errors).

### 3. Launch

```bash
COMPANY_CONNECT_PYTHON="$PWD/.venv/bin/python" ./run.sh
```

If your system Python already provides PySide6 and the other dependencies, run:

```bash
./run.sh
```

Run the app as your regular desktop user. The launcher accepts `COMPANY_CONNECT_PYTHON` to select a Python executable; no source files need to be edited.

<details>
<summary>Using distribution-provided PySide6</summary>

If your distribution provides the package, you can install the Qt bindings with:

```bash
sudo apt install python3-pyside6.qtwidgets
```

This package is available in [Ubuntu 26.04](https://packages.ubuntu.com/resolute/python3-pyside6.qtwidgets) and [Debian 13](https://packages.debian.org/trixie/python3-pyside6.qtwidgets). Package availability varies by release. Qt also documents the [virtual-environment installation](https://doc.qt.io/qtforpython-6/gettingstarted.html).

</details>

## First connection

1. Fill in the first server's **host**, **SSH port**, **username** and **password**.
2. Click **Add server** for each additional step in your route.
3. Use **↑ / ↓** to set the connection order. **×** removes a server; at least one must remain.
4. Choose whether to remember passwords under **Sites & settings**.
5. Click **Connect**. The status shows which server is being reached.
6. Use **Sites & settings** to open an internal website, or configure a client to use the local SOCKS5 proxy.
7. Click **Disconnect** when finished. Closing the app also closes its SSH connections.

Each server must be able to reach the next server's SSH address. The final server must be able to reach your internal websites.

![A fresh installation with blank fields](docs/images/first-launch.png)

Renaming or reordering a server keeps its password associated with the same host, port and username. Editing that destination clears the password field. Mouse-wheel scrolling does not change port values; type a port explicitly to edit it.

## Internal websites

In **Sites & settings**, enter your Keycloak and Swagger addresses. The buttons can also open other HTTP/HTTPS tools; use whichever internal URLs you need.

Website URLs are optional. A route can connect with both fields empty. Automatic browser opening is disabled by default and only runs when a URL is configured.

![Company sites and local connection preferences](docs/images/sites-settings.png)

The dedicated browser uses a separate local profile. Its window may stay open after disconnection, but its proxy is unavailable and it does not fall back to a direct connection. HTTPS certificate validation stays enabled.

## How it works

```text
Your computer → SSH server 1 → SSH server 2 → … → Final SSH server
                                                       │
                                                       └── Internal sites

Dedicated browser → 127.0.0.1:1080 (SOCKS5) → the SSH route
```

All SSH clients run on your device. Each connection reaches the next host through the preceding SSH connection, and the final connection exposes a local SOCKS5 listener. Packaged desktop apps use AsyncSSH; Android uses JSch and a native TUN-to-SOCKS engine. The default local port is **1080** and can be changed in settings.

The servers are used for SSH TCP forwarding. The app does not install software, upload configuration or run a remote shell on them. Normal SSH authentication and connection logging still follows each server's configuration.

**Traffic scope:** the dedicated browser sends its TCP requests through the proxy. Other applications keep their normal routing unless you explicitly configure them to use it. Desktop packages do not create a system-wide VPN interface. Android uses a system VPN interface for TCP and DNS, with the limitations described above.

## Privacy and local storage

| Data | Location |
| --- | --- |
| Route and preferences, without passwords | `~/.config/company-connect/settings.json` |
| Remembered desktop passwords | OS credential store: Secret Service / Keychain / Windows Credential Manager |
| SSH host keys | `~/.local/share/company-connect/known_hosts` |
| Dedicated browser profiles | `~/.local/share/company-connect/browser-profile/<port>/` |
| Activity | Kept in the current app window |

- Settings files use owner-only permissions. Passwords are excluded from the JSON configuration, process arguments and activity output.
- There is no plaintext password-file fallback. If the keyring is unavailable, you can enter passwords for the current session.
- The first host key seen for a server is stored locally. A changed key stops the connection; existing host-key records remain in use when servers are reordered.
- Packaged desktop SSH connections live inside the app process. The Linux source backend also uses a crash guard for OpenSSH processes. Normal disconnection closes the route in reverse order.
- Runtime settings, browser profiles, host keys, environment files and private development artifacts are excluded by `.gitignore`.

On Windows, desktop configuration and data live under `%LOCALAPPDATA%/CompanyConnect/`. On macOS they live under `~/Library/Application Support/CompanyConnect/`. Linux paths in the table remain compatible with existing installations.

Android encrypts the complete profile, including passwords, using AES-GCM with an Android Keystore key. Encrypted profiles and SSH host keys are private to the app and excluded from backup. Uninstalling or using **Clear saved profile** removes the saved information. Android saves credentials when you connect so the foreground VPN service can access them; there is no desktop-style session-only checkbox.

Existing local installations can still read the older two-server settings format. On the first save, that settings file is retained as `settings.v1.backup.json`. The old keyring format is supported as well.

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| Reconnecting repeatedly | Check the server number, address and port in the status/activity. Confirm the route order and that each host can reach the next one. |
| Sign-in failed | Verify that server's username and password. Password failures stop automatic attempts. |
| Local port is in use | Select another local proxy port under **Sites & settings**. |
| Forwarding is denied | Ask the server administrator whether your SSH account is allowed to create TCP forwards. |
| Keyring unavailable | Unlock your desktop keyring and check the session D-Bus, `python3-gi` and `gir1.2-secret-1`. Session-only passwords remain available. |
| Browser not found | Install Chrome/Chromium and make its executable available on `PATH`. |
| Browser cannot access its profile | Check browser packaging restrictions. Snap/Flatpak confinement may prevent access to the default profile directory. |
| HTTPS certificate error | Check the site's certificate and your organization's trusted CA configuration. The app keeps browser certificate checks enabled. |
| Keycloak stays on “Loading the Admin UI” | Confirm the tunnel is connected, then inspect the browser Console and Network tabs for failed scripts, iframe, hostname or authentication requests. A reachable HTML page alone does not confirm that the admin UI initialized. |
| Android company hostnames do not resolve | Use Automatic/Off for Android Private DNS and disable a manually configured public Secure DNS provider in the browser when your company requires private DNS. |
| Qt fails to start | Confirm a working graphical session. For an `xcb` plugin dependency error, check the Linux dependencies listed in the [Qt installation documentation](https://doc.qt.io/qtforpython-6/gettingstarted.html). |

## Development

Install the test dependency into the same environment (Linux OpenSSH checks also need the system components above):

```bash
.venv/bin/python -m pip install -r tests/requirements.txt
.venv/bin/python -m unittest discover -s tests -p test_native.py -v
.venv/bin/python tests/test_ui.py
.venv/bin/python tests/test_core.py
```

The GUI checks use actual Qt widgets with fake network/keyring boundaries. Core checks use real OpenSSH clients, disposable loopback SSH servers, a local HTTP server, headless Chrome and an isolated temporary keyring entry. They cover one-, two- and four-server routes, credential migration, reconnection, cleanup and proxy behavior after disconnecting.

Core integration checks need Chrome/Chromium and a working Secret Service session. They use synthetic accounts and loopback addresses, never deployment credentials.

To regenerate the screenshots:

```bash
.venv/bin/python tools/render_screenshots.py
```

The renderer replaces settings/keyring access with blank or documentation-only fixtures. It does not open network connections or read personal configuration.

| File | Purpose |
| --- | --- |
| `app.py` | Desktop interface and connection controls |
| `core.py` | Route settings, credential storage, SSH processes and browser setup |
| `native_transport.py` | Portable in-process desktop SSH routes |
| `android/` | Android VPN service, encrypted profiles and mobile interface |
| `tools/build_desktop.py` | Native desktop installer build and bundled GUI smoke check |
| `tools/build_android_native.py` | Pinned Android packet engine build and license notices |
| `askpass.py` | Local password bridge for OpenSSH |
| `ssh_guard.py` | Linux parent-death cleanup |
| `run.sh` | Portable project launcher |
| `tests/` | GUI and integration checks |

### Building installers

On the target desktop OS, install `requirements-build.txt` and run `python tools/build_desktop.py`. Linux needs `dpkg-deb`; Windows needs Inno Setup 6; macOS needs Xcode Command Line Tools. The build performs an offline GUI smoke check against the frozen app and writes packages to `release-artifacts/`.

For Android use JDK 17, Gradle 8.9, SDK platform 35, build-tools 35.0.0 and NDK 27.2.12479018:

```bash
export ANDROID_NDK_HOME="$ANDROID_HOME/ndk/27.2.12479018"
python tools/build_android_native.py
cd android
gradle :app:assembleRelease :app:lintRelease
```

The native source is fetched at a pinned revision with pinned submodules. Generated libraries and license notices are not checked into Git. Sign the unsigned release APK with your own private Android keystore using `zipalign` and `apksigner`; never commit signing keys. Published APKs retain the same release key for future updates. See [the release checklist](docs/RELEASING.md) for package checks, signing and publication. The CI workflow also runs the VPN in an Android emulator against a disposable four-hop SSH fixture, with no company network or deployment credentials.

For bug reports, include your OS/app/Python versions and sanitized activity or error messages. Leave out passwords, tokens, private keys and personal server addresses.
