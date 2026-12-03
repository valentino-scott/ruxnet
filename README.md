# RustTunnel

RustTunnel is a Linux desktop workbench for running saved tunnels, forwarding a single TCP destination through an HTTP proxy, and diagnosing network connections. The repository is named Ruxnet. The app uses React and TypeScript for the interface and Tauri 2 with Rust for networking, local storage, and process management.

[Quick start](#quick-start-on-linux) · [Tunnel profiles](#run-a-saved-tunnel) · [TCP forwarding](#forward-a-single-tcp-destination) · [Diagnostics](#network-diagnostics) · [Profile sharing](#back-up-and-share-profiles) · [Android](#android-build-and-tethering) · [Troubleshooting](#troubleshooting)

## Choose the right connection flow

| Task | Where to go | What it opens |
| --- | --- | --- |
| Start an SSH, VLESS, VMess, Hysteria 2, or Shadowsocks profile | **Dashboard → Tunnel profiles** | A managed sing-box session. Configure client apps to use the proxy listener defined by the profile. |
| Send a TCP client to a specific server through an HTTP proxy | **Dashboard → TCP forwarding** | A local TCP port dedicated to the destination in the CONNECT request. |
| Check reachability or inspect a response | **HTTP Injector → Tools** | A one-off diagnostic with output in **Logs**. TCP checks can also repeat on an interval. |
| Share the configured TCP destination with another device | **HTTP Injector → Tools → Tethering Tools → Hotshare** | A TCP listener on a private or link-local IPv4 address. |

The managed runtime rejects TUN inbounds. For the local proxy workflow, keep listeners bound to loopback, leave automatic system proxy settings disabled in the configuration, and configure each client explicitly. **Network activity** charts system traffic across non-loopback interfaces. Its totals include other applications and virtual interfaces, so they can count traffic more than once.

## Quick start on Linux

### Install build prerequisites

From the repository root, use a current stable Rust toolchain with Cargo and a Vite 8-compatible Node.js version. The installed Vite package requires Node.js `^20.19.0 || >=22.12.0`. See [Tauri prerequisites](https://v2.tauri.app/start/prerequisites/) and [Vite requirements](https://vite.dev/guide/).

On Debian and Ubuntu releases with WebKitGTK 4.1 packages:

```bash
sudo apt update
sudo apt install build-essential pkg-config curl wget file \
  libgtk-3-dev libwebkit2gtk-4.1-dev libxdo-dev libssl-dev \
  libayatana-appindicator3-dev librsvg2-dev
```

Check the tools and install the locked frontend dependencies:

```bash
node --version
npm --version
rustc --version
cargo --version
npm ci
npm run tauri dev
```

Tauri starts Vite on port `1420` and opens the native window. Run `npm run dev` on its own when working on browser-rendered UI. Use the Tauri window to exercise commands that call the Rust backend.

### Install runtime tools for the features you use

| Tool | Used for |
| --- | --- |
| `sing-box` | Saved tunnels, including profiles created in SSH Settings. Install the command-line binary using the [official sing-box installation guide](https://sing-box.sagernet.org/installation/package-manager/). The generated SSH configuration uses sing-box 1.12 or later. |
| `ping` | ICMP diagnostics. On Debian and Ubuntu it is supplied by `iputils-ping`. |
| `nmcli` | Linux Wi-Fi hotspot creation and removal. Requires NetworkManager, a Wi-Fi adapter with AP support, and permission to manage connections. |
| `curl`, `nc`, `openssl` | Optional command-line clients for testing connections. The local smoke test also uses Python 3. |

**Settings → Dependencies** reports which commands the app can find. Entries for `xray`, `ssh`, `wg`, `ip`, and `openresolv` are availability checks. Dashboard tunnels currently launch sing-box, including for V2Ray/Xray-compatible profiles. WireGuard and the Proxy Manager runtime are staged.

```bash
command -v sing-box
sing-box version
command -v ping
command -v nmcli
```

After installing sing-box, select **Check again** on the dashboard. If it is visible in your terminal but missing from the app, launch RustTunnel from the same shell or make the binary available on the GUI session's `PATH`.

## Run a saved tunnel

### SSH profiles

1. Open **Profiles → SSH Settings** and select **New SSH profile**.
2. Enter a profile name, SSH host, port, and username. Use separate host and port fields.
3. Enter the trusted **server public host key** you obtained from the server administrator, in OpenSSH public-key form such as `ssh-ed25519 AAAA…`. This key identifies the server. Your SSH private key, when used, authenticates your account.
4. Select password or private-key authentication, enter the credential, and save. Credentials are held in memory for the app session. After reopening RustTunnel, re-enter the credential and save before starting the profile again.
5. Open **Dashboard → Tunnel profiles**, select the saved SSH profile, and press **Start tunnel**. Existing profiles also need a trusted server host key to start from the dashboard.

The SSH profile opens a SOCKS/HTTP listener on `127.0.0.1:1080`. When the listener is ready, copy the address from the logs card and set it as the proxy in the client app. The connection to the remote server may only be exercised when a client sends traffic. Watch the logs while testing and use **Stop tunnel** to close the session.

```bash
curl --noproxy '' --max-time 15 \
  --proxy socks5h://127.0.0.1:1080 https://example.com/
```

`socks5h` passes the destination hostname to the proxy. A browser's other tabs and unrelated apps continue using their own proxy settings.

### VLESS, VMess, Hysteria 2, and Shadowsocks

Open **sing-box**, create or import a JSON configuration, and save it as a profile. Then select it on the dashboard. The dashboard reads the first configured loopback SOCKS, HTTP, or mixed listener and shows its address while that session is running.

| Outbound | Settings to match with your server |
| --- | --- |
| `vless` or `vmess` | Host, port, server-issued UUID, and the transport and TLS settings supplied with the endpoint. |
| `hysteria2` | Host, port, authentication, and TLS server name. The connection uses QUIC over UDP. |
| `shadowsocks` | Host, port, encryption method, and credential. |

When a service supplies an Xray JSON file or a share URI, use its settings to obtain an equivalent **sing-box configuration** for this editor. DNS resolvers, HTTP CONNECT detours, TLS proxy settings, and external stunnel endpoints belong in the saved configuration when the tunnel needs them. See the [sing-box configuration reference](https://sing-box.sagernet.org/configuration/).

To check a configuration file before importing it:

```bash
sing-box check -c ./tunnel.json
```

RustTunnel checks the configuration again when starting it and captures sing-box stdout and stderr. The runtime keeps up to 300 lines and truncates individual lines at 2,000 characters. Stop an existing sing-box session before starting another.

### Local smoke test

Use this to verify the sing-box binary, profile selector, listener, and client path without credentials or a remote server. Save the following as `local-test.json`, import it on the **sing-box** page, and save the profile. The outbound is `direct`, so this exercise verifies the local proxy flow.

```json
{
  "log": { "level": "debug", "timestamp": true },
  "inbounds": [
    { "type": "mixed", "tag": "local", "listen": "127.0.0.1", "listen_port": 1080 }
  ],
  "outbounds": [
    { "type": "direct", "tag": "direct" }
  ],
  "route": { "final": "direct" }
}
```

```bash
sing-box check -c ./local-test.json
```

From a directory you are comfortable serving locally, start a test HTTP server:

```bash
python3 -m http.server 8000 --bind 127.0.0.1
```

In RustTunnel, start the saved test profile. Use a second terminal to send a request through the local proxy:

```bash
curl --noproxy '' --max-time 10 \
  --proxy socks5h://127.0.0.1:1080 http://127.0.0.1:8000/
```

A successful run returns the test server's response and produces an access line in its terminal. Stop the tunnel in RustTunnel and press Ctrl+C in the test server terminal. If either port is occupied, choose an unused port and update the matching configuration and commands.

## Forward a single TCP destination

1. In **Dashboard → TCP forwarding**, expand **Proxy and payload settings**.
2. Enter the HTTP proxy's host and port, or load a saved HTTP proxy profile. Supply both Basic proxy credentials if the proxy requires them. The HTTP proxy connection sends Basic credentials without TLS.
3. Paste a standard HTTP CONNECT request, or use **Payload Generator → Use on dashboard** to fill the request portion. The request line identifies the destination, and the `Host` header must match.

```http
CONNECT example.com:443 HTTP/1.1
Host: example.com:443
```

4. Press **Start forward**. RustTunnel verifies the upstream CONNECT handshake and opens a loopback listener. Point a TCP client at the displayed address. Each client opens a new upstream CONNECT stream to the same destination.
5. Press **Stop forward** to close the listener and its active sessions.

To check a TLS destination through the forward, substitute the displayed local port for `12345`. Keep the original destination hostname for SNI and certificate verification.

```bash
openssl s_client -connect 127.0.0.1:12345 \
  -servername example.com -verify_hostname example.com -verify_return_error </dev/null
```

The request parser accepts standard HTTP/1.0 and HTTP/1.1 CONNECT lines and validated headers. Use the credential fields for proxy authentication. Request bodies, folded headers, and arbitrary injection templates are outside this flow. The generator also previews GET, HEAD, and OPTIONS requests. Use **ResponseChecker** to actually send one of those methods.

### Share the forward on a local network

Open **HTTP Injector → Tools → Tethering Tools**. For an existing network, enter the computer's private or link-local IPv4 address and choose **Start Hotshare**. If you already started a loopback forward, stop it first. Connect a TCP client on the other device to the displayed shared IP and port.

On Linux, **Wi-Fi hotspot** can create a password-protected NetworkManager access point and fill in its address for Hotshare. Stop Hotshare to close its TCP listener, and stop the hotspot to remove the temporary NetworkManager connection. Keep Hotshare on a trusted network, since a device that can reach the listener can access the configured destination.

```bash
ip -brief address
nmcli device status
```

## Network diagnostics

Open **HTTP Injector → Tools** and choose the check that matches the problem.

| Check | What it tells you |
| --- | --- |
| System DNS | Whether the OS resolver returns addresses for a hostname. |
| DNS over UDP | Whether a specified resolver answers a DNS A query. |
| TCP | Whether a connection to a host and port can be opened. Use the repeat option to watch intermittent failures. |
| ICMP | Whether the target answers a system `ping`. A blocked ping can coexist with working TCP service. |
| TLS | Whether the TLS handshake succeeds against bundled public roots, plus the negotiated protocol and cipher. |
| HTTP CONNECT | Whether the proxy accepts the destination and optional Basic credentials. The diagnostic closes the connection after the check. |
| ResponseChecker | Sends one GET, HEAD, or OPTIONS request. Reports the status line, response headers, connection address, timing, TLS details for HTTPS, and estimated CDN provider. Headers are bounded and Set-Cookie values are redacted. |

**HTTP Injector → Home** edits saved direct-TCP and HTTP-proxy diagnostic profiles. **Logs** supports filtering, searching, clearing, and exporting diagnostic entries. **Settings** controls request timeout, repeat interval, retained diagnostic entries, the default tool, and the startup page.

```bash
getent ahosts example.com
ping -c 3 example.com
curl -I --max-time 10 https://example.com/
```

## Back up and share profiles

| Format | Use it for | What to expect |
| --- | --- | --- |
| JSON backup | Bulk backup and restore through the header or **Profiles** | Unencrypted profile settings. A saved sing-box configuration can contain credentials. Session-only SSH and injector credentials are excluded. Locked profiles are excluded. |
| Open `.rt` | Send a single editable profile | Passphrase-encrypted. The recipient can inspect, edit, and share the imported copy. Supported session credentials can be included when present. |
| Locked `.rt` | Share a configured HTTP CONNECT forward | The recipient starts and stops it from **Profiles**. The app hides its configuration and asks for the passphrase when starting it. Keep the original file for restoration. |

Choose **Share encrypted .rt** on a profile card, or **Share .rt** in HTTP Injector. You can set an expiry date and restrict the file to a RustTunnel installation ID. The recipient can copy this app-generated ID from **Device ID** or **Settings**. Expiry is inclusive through the selected local calendar date, and the app checks expiry and device restrictions locally. Locked sharing protects what the interface displays. Anyone with both the file and its passphrase can decrypt the data outside the app.

The `.rt` format uses AES-256-GCM with a PBKDF2-SHA-256 key derived from the passphrase. Send the passphrase separately. Ordinary profiles are stored at `ruxnet/profiles.json` beneath Tauri's app config directory. Under the standard Linux layout, that is `${XDG_CONFIG_HOME:-$HOME/.config}/com.ruxnet.desktop/ruxnet/profiles.json`. App preferences and the installation ID live in local webview storage. sing-box runtime configs are written temporarily under the app cache directory with owner-only permissions on Unix and are cleaned up when the process stops or exits.

## Build and test

Run the commands from the repository root.

| Command | What it does |
| --- | --- |
| `npm ci` | Installs the dependencies recorded in `package-lock.json`. |
| `npm run dev` | Starts the Vite development server. |
| `npm run build` | Type-checks TypeScript and builds the frontend into `dist/`. |
| `npm run preview` | Serves the built frontend for browser preview. |
| `npm run tauri dev` | Starts the native development app and frontend server. |
| `npm run tauri build` | Builds the release app and configured desktop bundle targets. |
| `npm run tauri build -- --bundles deb` | Builds the Debian bundle on Linux. |
| `cargo test --locked --manifest-path src-tauri/Cargo.toml` | Runs the Rust backend tests, including tests that bind loopback TCP or UDP sockets. Add `--offline` when the locked dependencies are already cached. |

Bundle files appear under `src-tauri/target/release/bundle/`. On Debian-based Linux, install the build by passing the exact generated filename to `apt`:

```bash
find src-tauri/target/release/bundle -type f
sudo apt install "./src-tauri/target/release/bundle/deb/<package-file>.deb"
```

Replace `<package-file>` before running the second command.

To collect backend debug output while reproducing an issue:

```bash
RUST_LOG=ruxnet_lib=debug npm run tauri dev
```

### Repository layout

| Path | Responsibility |
| --- | --- |
| [src/App.tsx](src/App.tsx) and [src/App.css](src/App.css) | Screens, profile selection, connection controls, and responsive layout. |
| [src-tauri/src/lib.rs](src-tauri/src/lib.rs) | Registers native commands and managed application state. |
| [src-tauri/src/network.rs](src-tauri/src/network.rs) | Network diagnostics, system traffic counters, and CONNECT forwarding. |
| [src-tauri/src/singbox_runtime.rs](src-tauri/src/singbox_runtime.rs) | Runtime validation, launch, stop, temporary configs, and log capture. |
| [src-tauri/src/profiles.rs](src-tauri/src/profiles.rs) and [src-tauri/src/locked_profile.rs](src-tauri/src/locked_profile.rs) | Ordinary profile storage and locked profile processing. |
| [src-tauri/src/hotspot.rs](src-tauri/src/hotspot.rs) and [src-tauri/src/android_tethering.rs](src-tauri/src/android_tethering.rs) | Linux NetworkManager control and the Android tethering bridge. |

## Android build and tethering

Use Java 21, the Android SDK command-line tools, Platform 36, and NDK r27c. The Android build needs the repository's customized Gradle project under `src-tauri/gen/android`, including `TetheringPlugin.kt`. The plugin opens system tethering settings and lists active network addresses. Preserve it when regenerating native build files. See [Tauri mobile prerequisites](https://v2.tauri.app/start/prerequisites/#configure-for-mobile-targets).

Adjust these paths to your local Android Studio and SDK installations:

```bash
export JAVA_HOME=/opt/android-studio/jbr
export ANDROID_HOME="$HOME/Android/Sdk"
export PATH="$JAVA_HOME/bin:$ANDROID_HOME/cmdline-tools/latest/bin:$ANDROID_HOME/platform-tools:$PATH"

sdkmanager "platform-tools" "platforms;android-36" "build-tools;36.0.0" "ndk;27.2.12479018"
sdkmanager --licenses
export NDK_HOME="$ANDROID_HOME/ndk/27.2.12479018"

rustup target add aarch64-linux-android
npm run tauri android build -- --apk --debug --target aarch64
find src-tauri/gen/android/app/build/outputs/apk -name '*.apk' -print
```

Accept SDK licenses and enable USB debugging before installing the ARM64 debug APK on a test device. Use the exact APK path printed by `find`.

```bash
adb devices
adb install -r "/path/to/generated.apk"
```

On the phone, open **HTTP Injector → Tools → Tethering Tools → Open Android tethering settings**. Enable Wi-Fi hotspot, USB tethering, or Bluetooth tethering in Android. Connect the other device, select the phone's address for that network in RustTunnel, and start **Hotshare**. If the address list is empty, use the gateway address shown on the connected device. The APK supports this forwarding workflow. It does not bundle the sing-box binary or provide an Android VPN service.

## Troubleshooting

| Symptom | Check |
| --- | --- |
| `sing-box required` | Run `command -v sing-box` and `sing-box version`. Verify the binary is on the app's `PATH`, then select **Check again**. |
| Start tunnel is disabled | Select a saved profile and stop any managed sing-box session already running. Use **SSH Settings** or the **sing-box** page to save a profile first. |
| SSH asks for a credential or host key | Open **SSH Settings**, update the selected profile with the trusted host key and current session credential, and save. Use the public key obtained from the server administrator. |
| Configuration is rejected | Run `sing-box check -c ./tunnel.json` with the same binary. Check the installed version, inbound listen address, outbound settings, and route tags. Use a loopback proxy inbound for this workflow. |
| Address already in use | Run `ss -ltn`. Stop the conflicting listener or pick another port in the saved sing-box configuration. Generated SSH profiles use port `1080`. |
| Tunnel is listening but app traffic fails | Configure the client to use the address and protocol shown in the dashboard. Send one request and check the logs for DNS, authentication, or TLS errors from the remote endpoint. |
| HTTP CONNECT returns 407 | Check the proxy credentials. Other response codes and timeouts are recorded in the forwarding or diagnostic logs. |
| Hotshare is unreachable | Check that both devices share the same network and that the chosen IPv4 address belongs to the host. Verify the local firewall permits the specific listener port and that the network allows traffic between clients. |
| Tauri cannot open the dev server | Port `1420` is fixed in the dev config. Run `ss -ltn 'sport = :1420'` to identify the listener and close the conflicting process if it belongs to you. |
