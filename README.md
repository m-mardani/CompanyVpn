<p align="center">
  <img src="icon.svg" width="76" alt="Company Connect icon">
</p>

<h1 align="center">CompanyVpn</h1>

<p align="center">
  <strong>Company Connect for desktop & Android</strong><br>
  Route apps through one or more SSH servers on Ubuntu, Windows, macOS and Android.
</p>

![Company Connect connection route](docs/images/connection-route.png)

Choose an SSH route, click **Connect** and approve the VPN prompt. With **Device VPN** enabled, apps use the final server’s internet connection for supported traffic. Your SSH servers need no extra packages, VPN service, administrator changes or permanent configuration.

**Optional WireGuard on Ubuntu** — [Native WireGuard setup, import and recovery](docs/WIREGUARD.md). Keep SSH, import a client profile without SSH, or choose **Install WireGuard on server** for a reviewed single-server setup. Connect never provisions servers. This milestone requires a separately installed local helper and disposable-VM verification.

**Upgrading from 0.2.0?** Desktop profiles now default to Device VPN. On both desktop and Android, turn on **Relay UDP** once for an existing profile if your final server permits temporary Python commands. New profiles have it enabled. Check the connected status to see whether UDP is available.

**Fresh installations start empty.** There are no preconfigured accounts, server addresses or internal websites. Screenshots use documentation-only IP addresses and reserved example domains.

[Installation](#installation) · [First connection](#first-connection) · [How it works](#how-it-works) · [Privacy](#privacy-and-local-storage) · [Troubleshooting](#troubleshooting) · [Development](#development)

## Features

- **[Saved connections](#saved-connections)** let you switch between named profiles with separate routes, passwords and preferences. Your existing route becomes **Default** on upgrade.
- **Device VPN** routes IPv4 and IPv6 through a virtual adapter. TCP and mapped DNS use SSH forwarding. Optional UDP uses a session-only relay.
- **An ordered server route** lets you add, remove, rename and reorder SSH servers. Direct single-server connections work too.
- **One connection switch** lets you connect, cancel an attempt or disconnect the whole route. Opening the desktop app again restores its existing window and keeps the current connection.
- **Optional password storage** lets you remember credentials in your system keyring, or enter them for the current session.
- **Automatic reconnection** rebuilds the route after a network interruption. Authentication failures and changed host keys stop the attempt.
- **A separate company browser** can open Keycloak, Swagger or another internal website using a dedicated Chrome/Chromium profile.
- **Proxy only** is available on desktop. Clear Device VPN to leave the system routes and DNS unchanged.
- **Connection activity** shows the current step and errors with passwords redacted.

## Download an installer

Open [GitHub Releases](https://github.com/m-mardani/CompanyVpn/releases/latest) and select the package for your device. Installers include their runtime. Python, Java, Git and OpenSSH do not need to be installed separately.

| Platform | Package | Minimum system |
| --- | --- | --- |
| Android | `CompanyConnect-0.4.0-android.apk` | Android 10+, ARM64, ARMv7 or x86_64 |
| Windows | `CompanyConnect-0.4.0-windows-x64-setup.exe` | Windows 10/11, x64 |
| macOS / Apple Silicon | `CompanyConnect-0.4.0-macos-arm64.dmg` | macOS 13+, M-series Mac |
| macOS / Intel | `CompanyConnect-0.4.0-macos-x64.dmg` | macOS 13+, Intel Mac |
| Ubuntu | `CompanyConnect-0.4.0-ubuntu-amd64.deb` | Ubuntu 22.04+, x86_64 desktop |

- **Windows:** run the installer as your normal user. It installs per user and has an uninstaller. This release has no commercial code-signing certificate, so Windows may show an unknown-publisher warning.
- **macOS:** open the DMG and drag Company Connect to Applications. This release is ad-hoc signed, without Apple notarization. If Gatekeeper blocks it, review the download and use **System Settings → Privacy & Security → Open Anyway**.
- **Ubuntu** users can run `sudo apt install ./CompanyConnect-0.4.0-ubuntu-amd64.deb`, then launch Company Connect from Applications. A desktop keyring is needed only to remember passwords.
- **Android:** download the APK to your device and allow installation from the browser/file manager when Android asks. The APK uses a normal Android release signature. Enter the route, tap Connect and approve Android's VPN prompt. Use Disconnect in the app or notification to stop it. Android's system VPN settings also allow revoking access.

Compare downloaded files with `SHA256SUMS.txt` in the same release. Builds run on native GitHub runners; release notes link to the build and test evidence.

## Traffic and server requirements

| Mode | Traffic | What the server needs |
| --- | --- | --- |
| Device VPN | Device TCP over IPv4 / IPv6 and mapped DNS. General UDP is blocked when the relay is off or unavailable. | SSH with TCP forwarding enabled |
| Device VPN with Relay UDP | Adds UDP, including datagrams from apps using QUIC, inside the SSH connection | A POSIX shell, SSH command access and an existing Python 3.8+ interpreter on the final server |
| Proxy only on desktop | Dedicated browser and explicitly configured SOCKS5 clients | SSH with TCP forwarding enabled |

The optional [UDP relay](android/app/src/main/assets/udp_relay.py) runs in memory via an SSH exec channel. It uses Python’s standard library, opens outbound UDP sockets and exits with the session. It does not install files, start a listening service or require root. Only enable it on a server where you are allowed to run commands. If the relay cannot start, the status says **other UDP blocked**. UDP travels inside an ordered TCP connection and may be slower for calls or games.

With **Relay UDP** enabled, the final server also checks DNS results for hostnames that list IPv6 first. When an IPv4 address is available, the device VPN prefers it for those sites to avoid delays on servers with unreliable IPv6 connectivity. IPv6-only names and explicit IPv6 destinations still work through servers with IPv6 access. If a TCP connection to the selected IPv4 address fails, the client retries the original hostname through SSH.

This is a device VPN for applications. Raw ICMP, ping, IPsec ESP and arbitrary IP protocols are unsupported. It does not provide inbound port forwarding or cover other devices on your LAN. The first SSH connection, local loopback and essential network management traffic must remain reachable. The first server’s hostname may be resolved before VPN activation. The exit server must have internet access, including IPv6 if you need direct IPv6 destinations.

**Wait for Connected before using the VPN.** Device routing stays active during normal automatic SSH reconnection. System routing resumes on disconnect, terminal failure or service shutdown. There is no persistent always-on kill switch. Android uses the system VPN slot. On desktop, stop competing VPNs first. Custom routing, firewall or DNS policies can prevent the VPN from working.

## Requirements (running from source)

| Component | Requirement |
| --- | --- |
| Operating system | Linux, Windows or macOS desktop |
| Python | Python 3.10+ with PySide6 Widgets |
| Git | A client with SHA-256 repository support; this GitHub repository uses SHA-256 |
| SSH backend | AsyncSSH for Device VPN and bundled apps. Linux source proxy-only mode can use OpenSSH |
| Password storage | OS keyring: Windows Credential Manager, macOS Keychain, or Linux Secret Service |
| Device VPN | Bundled HEV packet engine, administrator approval and OS network controls |
| Dedicated browser (optional) | Google Chrome, Chromium or Microsoft Edge |
| Server access | An SSH account on each server, with TCP forwarding permitted |

The Linux source app has been exercised on **Ubuntu 26.04, Python 3.14 and Qt 6.10.2**. Packaged apps use an in-process AsyncSSH backend on each desktop OS. Other Linux setups may need different package names.

Password sign-in and password-style keyboard-interactive prompts are supported. SSH keys, MFA codes and interactive remote `sudo` prompts are not automated by this version. Do not enter `sudo ssh` as a server: each hop has its own host, port and SSH account.

## Installation

### 1. Install the system components

On Ubuntu/Debian:

```bash
sudo apt update
sudo apt install git build-essential iproute2 nftables pkexec openssh-client python3 python3-venv \
  python3-gi gir1.2-secret-1 gnome-keyring
```

Use your normal desktop session so the app can reach the session D-Bus and keyring. Install Google Chrome or your distribution's Chromium package separately. Chrome is the browser used for the integration checks; sandboxed browser packages may need additional filesystem access for the dedicated profile.

### 2. Clone and prepare Python

```bash
git clone https://github.com/m-mardani/CompanyVpn.git
cd CompanyVpn

python3 -m venv --system-site-packages .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python tools/build_vpn.py
```

`--system-site-packages` makes the distribution's PyGObject/libsecret bindings available inside the environment. Qt's Python packages are declared in [`requirements.txt`](requirements.txt).

If cloning or pushing reports a hash-algorithm mismatch, use a current Git client and clone the repository again. A separately initialized local repository must use the same object format. See [GitHub's hash-algorithm guidance](https://docs.github.com/en/get-started/using-git/pushing-commits-to-a-remote-repository#dealing-with-hash-algorithm-mismatch-errors).

### 3. Launch

The launcher uses `COMPANY_CONNECT_PYTHON` if set, then the project's `.venv/bin/python` if available, then `python3` on your PATH.

```bash
./run.sh
```

Run the app as your regular desktop user. Device VPN requests elevation for a separate routing helper. On Ubuntu it needs /dev/net/tun, iproute2, nftables, systemd-resolved and a desktop policy agent. Windows uses the bundled Wintun driver and Windows Filtering Platform. macOS uses utun, the system packet filter and a temporary DNS service. You can use proxy-only mode without building or elevating the helper. The launcher accepts `COMPANY_CONNECT_PYTHON` to select a Python executable without editing any source files.

<details>
<summary>Using distribution-provided PySide6</summary>

If your distribution provides the package, you can install the Qt bindings with:

```bash
sudo apt install python3-pyside6.qtwidgets
```

This package is available in [Ubuntu 26.04](https://packages.ubuntu.com/resolute/python3-pyside6.qtwidgets) and [Debian 13](https://packages.debian.org/trixie/python3-pyside6.qtwidgets). Package availability varies by release. Qt also documents the [virtual-environment installation](https://doc.qt.io/qtforpython-6/gettingstarted.html).

</details>

## Saved connections

On Ubuntu, Windows, macOS and Android, use **Connection profile** to choose a saved route. The app opens the last selected profile. Your existing route appears as **Default** on upgrade.

1. Disconnect before switching. Choose **+ New** on desktop or **+ New profile** on Android and give the connection a name.
2. Enter the server details. Use **Add server** only for an additional hop on the same route.
3. Choose **Save changes** on desktop or **Save route securely** on Android. Desktop passwords are saved only if you enable **Remember passwords**. On Ubuntu each profile can also have its own WireGuard configuration.
4. Choose **Manage** to rename or delete the current profile. Deleting a profile leaves other routes and shared SSH host keys intact. Close dedicated browser windows before switching, as different connections can use the same local proxy port.

Profiles stay on the device. Enter them separately on each device. The installers contain no saved connections.

## First connection

1. Fill in the first server's **host**, **SSH port**, **username** and **password**.
2. Click **Add server** for each additional step in your route.
3. Use **↑ / ↓** to set the connection order. **×** removes a server; at least one must remain.
4. Choose whether to remember passwords under **Sites & settings**.
5. Leave **Device VPN** checked on desktop for system routing. Check **Relay UDP** if your final account supports it. Android always uses device routing.
6. Click **Connect**, approve the system prompt and wait for the status. Use your normal apps. The dedicated company browser remains optional.
7. Click **Disconnect** when finished. Closing the app also closes its SSH connections.

The device must be able to reach the first SSH host and port **before** the VPN starts. Each server must be able to reach the next server's SSH address. The final server must be able to reach your internal websites.

On Ubuntu, an unsuccessful first connection returns control to **Connect**. Automatic reconnection starts only after the route has worked once. The Linux routing helper leaves TCP traffic to the first server's SSH port on the existing network policy. Traffic for other ports on that same address follows the device VPN.

![A fresh installation with blank fields](docs/images/first-launch.png)

Renaming or reordering a server keeps its password associated with the same host, port and username. Editing that destination clears the password field. Mouse-wheel scrolling does not change port values; type a port explicitly to edit it.

### Direct connections on Android

Leave **Use laptop relay for this session** off, enter the SSH server details, and tap **Connect**. A saved relay code stays available but has no effect in direct mode. The phone and laptop can use different networks. Each device must be able to reach the first server’s SSH address and port on its own.

The Android client follows the internet network selected by Android. If the first connection fails on a stable network, the app stops and shows the failed step. A TCP connection attempt has a 15-second budget per SSH hop. DNS, SSH negotiation and VPN setup take additional time. A network change interrupts SSH and starts a fresh connection on the new network. Open streams can break during the switch. After the first successful connection the VPN holds its routes during automatic retries. Before the first connection and after disconnect or terminal failure, ordinary device routing applies. Wait for **Connected · Direct** before sending private traffic.

The VPN captures IPv4 and IPv6 routes. TCP and DNS use the final SSH server. For other UDP traffic leave **Relay UDP** on and check that the status includes UDP. Unsupported protocols are blocked. Throughput depends on the active network, SSH server, congestion and latency. Additional SSH hops and carrying UDP over TCP can slow streaming.

### Optional Wi-Fi relay for Android

If the phone cannot reach the first SSH server but a trusted laptop on the same Wi-Fi can, run the helper from this checkout.

1. Verify the SSH server key independently and make sure OpenSSH on the laptop already trusts it. Use the same hostname and port in the phone profile and helper.
2. Replace the example addresses below with the laptop's LAN address, the phone's current Wi-Fi address and the first server. Add `--ssh-port` for a nonstandard port.

```bash
python3 tools/phone_wifi.py --listen 192.168.1.10 --phone 192.168.1.20 --server ssh.example.org
```

3. Turn on **Use laptop relay for this session** and copy the code from your trusted laptop into **Laptop relay code** below the server list. Tap **Connect**. Keep the laptop awake and its network route available. If the LAN addresses change, restart the helper with the new addresses and update the code.
4. Tap **Disconnect** to stop the VPN. The helper exits after ten minutes without a phone connection or immediately with Ctrl+C. The next connection defaults to direct SSH. The code stays encrypted on the phone until you clear it and save. During a switch to mobile data the app connects directly to the SSH server and keeps verifying the paired key. The relay is only used on Wi-Fi.

The helper accepts one connection from the specified IPv4 address and forwards it to one fixed SSH endpoint. Use it on a trusted LAN only. A source address can be reassigned. The phone verifies the SSH host key against the code and any previously saved key before sending the password. Keep the code private because it includes network details. No USB cable is required during use.

## Internal websites

In **Sites & settings**, enter your Keycloak and Swagger addresses. The buttons can also open other HTTP/HTTPS tools; use whichever internal URLs you need.

Website URLs are optional. A route can connect with both fields empty. Automatic browser opening is disabled by default and only runs when a URL is configured.

![Company sites and local connection preferences](docs/images/sites-settings.png)

The dedicated browser uses a separate local profile. Its window may stay open after disconnection, but its proxy is unavailable and it does not fall back to a direct connection. HTTPS certificate validation stays enabled.

## How it works

```text
Apps → virtual adapter → HEV → private loopback SOCKS bridge → SSH route → Internet
Company browser → local SOCKS5 proxy (desktop) ────────────────┘
```

All SSH clients run on your device. The next SSH connection travels inside the preceding connection. The final server opens the destination connection. Desktop uses AsyncSSH for VPN mode. Android uses JSch and VpnService. The optional desktop browser proxy listens on 127.0.0.1, port 1080 by default. The packet engine uses a separate authenticated local port.

The built-in DNS mapper returns short-lived IPv4 addresses from 198.19.0.0/16. The bridge sends the original hostname through SSH for resolution at the final server. This supports private hostnames and keeps ordinary lookups away from the local ISP. It is not a general-purpose DNS server for arbitrary record types. Private DNS, secure DNS inside a browser and enterprise resolver policies can affect private names. The adapter uses 198.18.0.1, 198.18.0.2 and a private IPv6 address. Avoid overlapping routes.

On desktop, the routing helper requests temporary routes, DNS settings and outbound filters. It watches the control connection and removes its changes when the app disconnects or exits normally. If setup fails, the app reports an error without switching to proxy only. Android keeps its VPN interface while rebuilding the SSH route. SSH authentication, command and connection logging follows the server’s policy.

## Privacy and local storage

| Data | Location |
| --- | --- |
| Original route and preferences, without passwords | `~/.config/company-connect/settings.json` |
| Profile names and last selection | `~/.config/company-connect/profiles/index.json` |
| Additional routes and preferences, without passwords | `~/.config/company-connect/profiles/<id>.json` |
| Remembered desktop passwords | OS credential store: Secret Service / Keychain / Windows Credential Manager |
| SSH host keys | `~/.local/share/company-connect/known_hosts` |
| Dedicated browser data | `~/.local/share/company-connect/browser-profile/`, separated by profile and port or transport |
| Activity | Kept in the current app window |

- Settings files use owner-only permissions. Passwords are excluded from the JSON configuration, process arguments and activity output.
- There is no plaintext password-file fallback. If the keyring is unavailable, you can enter passwords for the current session.
- For a new Linux profile directory on a separate volume, an empty `profiles/systemd-user` marker opts additional profiles into user-scoped `systemd-creds` encryption. Set this up before adding profiles. Encrypted `.cred` files are bound to the machine, user and profile ID. The original route and WireGuard keys continue to use Secret Service.
- The first host key seen for a server is stored locally. A changed key stops the connection; existing host-key records remain in use when servers are reordered.
- Packaged desktop SSH connections live inside the app process. The Linux source proxy-only backend uses a crash guard for OpenSSH processes. Normal disconnection closes the route in reverse order.
- Runtime settings, browser profiles, host keys, environment files and private development artifacts are excluded by `.gitignore`.

On Windows, desktop configuration and data live under `%LOCALAPPDATA%/CompanyConnect/`. On macOS they live under `~/Library/Application Support/CompanyConnect/`. Linux paths in the table remain compatible with existing installations.

Android encrypts all profiles, including names and passwords, using AES-GCM with an Android Keystore key. Encrypted profiles and SSH host keys are private to the app and excluded from backup. Uninstalling or using **Manage → Clear all profiles** removes the saved information. Android saves credentials when you connect so the foreground VPN service can access them.

Existing local installations can still read the older two-server settings format. On the first save, that settings file is retained as `settings.v1.backup.json`. The old keyring format is supported as well.

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| Administrator approval denied | Approve the system request for device routing or explicitly choose proxy only on desktop. |
| Device VPN fails during setup | Stop competing VPNs. Check system DNS, IPv6 support, the OS firewall and the virtual adapter driver. |
| Other UDP blocked | Enable Relay UDP. The final SSH account must permit commands and already have Python 3.8 or later. TCP and mapped DNS still work. |
| Ping fails | Use a normal HTTPS request to verify connectivity. ICMP is unsupported. |
| Reconnecting repeatedly | Check the server number, address and port in the status/activity. Confirm the route order and that each host can reach the next one. |
| SSH works on the laptop but the phone times out | A laptop tunnel can reach servers that Wi-Fi alone cannot. See [Optional Wi-Fi relay](#optional-wi-fi-relay-for-android). |
| SSH sign-in failed | Verify the username and password and confirm the server permits password login for this account. Android submits the saved password once per hop and stops on rejection, including “Too many authentication failures”. Correct the profile before tapping **Connect** again. |
| SSH host key verification failed | Confirm the server fingerprint with its administrator before reconnecting. A changed key can indicate that the address points to a different server. |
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
.venv/bin/python -m unittest discover -s tests -p test_vpn.py -v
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
| `device_vpn.py` | Desktop elevation and routing helper lifetime |
| `vpn_helper.py` | Virtual adapter, OS routes, outbound protection, DNS and cleanup |
| `vpn_bridge.py` | Private authenticated TCP and UDP transport |
| `tools/build_vpn.py` | Pinned desktop engine, notices and Windows filter build |
| `android/` | Android VPN service, encrypted profiles and mobile interface |
| `tools/build_desktop.py` | Native desktop installer build and bundled GUI smoke check |
| `tools/build_android_native.py` | Pinned Android packet engine build and license notices |
| `askpass.py` | Local password bridge for OpenSSH |
| `ssh_guard.py` | Linux parent-death cleanup |
| `run.sh` | Portable project launcher |
| `tests/` | GUI and integration checks |

### Building installers

On the target desktop OS, install `requirements-build.txt`, then run `python tools/build_vpn.py` and `python tools/build_desktop.py` in order. Linux needs `dpkg-deb`. Windows needs an x64 Visual Studio developer environment, Clang, GNU make, Git sh and Inno Setup 6. macOS needs Xcode Command Line Tools. The build performs an offline GUI smoke check against the frozen app and writes packages to `release-artifacts/`.

For Android use JDK 17, Gradle 8.9, SDK platform 35, build-tools 35.0.0 and NDK 27.2.12479018:

```bash
export ANDROID_NDK_HOME="$ANDROID_HOME/ndk/27.2.12479018"
python tools/build_android_native.py
cd android
gradle :app:assembleRelease :app:lintRelease
```

The native source is fetched at a pinned revision with pinned submodules. Generated libraries and license notices are not checked into Git. Sign the unsigned release APK with your own private Android keystore using `zipalign` and `apksigner`; never commit signing keys. Published APKs retain the same release key for future updates. See [the release checklist](docs/RELEASING.md) for package checks, signing and publication. The CI workflow also runs the VPN in an Android emulator against a disposable four-hop SSH fixture, with no company network or deployment credentials.

For bug reports, include your OS/app/Python versions and sanitized activity or error messages. Leave out passwords, tokens, private keys and personal server addresses.
