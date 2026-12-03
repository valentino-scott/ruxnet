# RustTunnel

RustTunnel is a Linux desktop tunneling application built with Tauri 2, Rust, React, TypeScript, and Tailwind CSS.

## Development

Install Linux build dependencies and Node.js 20+ first:

```bash
sudo apt install libgtk-3-dev libwebkit2gtk-4.1-dev libayatana-appindicator3-dev librsvg2-dev
npm install
npm run tauri dev
```

## Build

```bash
npm run build
npm run tauri build
```

The desktop bundle is generated under `src-tauri/target/release/bundle/`.

## Milestone 1 status

The first implementation milestone includes:

- Tauri 2 application and Rust backend
- Responsive VS Code-inspired dark workbench
- Profile creation, editing, duplication, deletion, search and default selection
- Full JSON profile backup/restore and encrypted single-profile `.rt` sharing
- Local profile persistence under the OS application config directory
- Live dashboard receive/transmit graph and counters from Linux network statistics
- Automatic detection of `sing-box`, `xray`, `ssh`, `wg`, `ip`, and `openresolv`

The sing-box page includes a managed user-space runtime, described below. SSH Settings saves SSH hosts, ports, usernames, and authentication preferences, but does not yet start SSH connections; SSH Tunnel and other external engines remain staged modules.

The dashboard samples `/proc/net/dev` once per second while open, sums non-loopback interface counters, and smoothly animates a 60-second receive/transmit graph between samples. Totals reset when the underlying interfaces or system counters reset; virtual interfaces are included and may cause aggregate double-counting. Expand **Proxy and payload settings** to enter an HTTP proxy and standard CONNECT request. Dashboard **Start** runs a one-off CONNECT check and shows its connection log; it does not keep a tunnel open. Raw payloads and request bodies are not sent. sing-box process output remains available on the sing-box page.

The sing-box page provides the managed user-space runtime. SSH and WireGuard selections remain settings/staged modules and do not claim to start a tunnel.

## SSH settings and device ID

The sidebar's **SSH Settings** page lets you save SSH profile host, port, username, and choose password or private-key authentication. Passwords and private-key contents remain in memory for the current app session and are not written to local profile files. They can be included intentionally in encrypted `.rt` profile shares. The settings page does not currently connect to the SSH server.

The sidebar's **Device ID** page displays and copies the stable, app-generated installation ID used by `.rt` device restrictions. It is not a hardware serial number. The same ID is also available in Settings.

## Network tools

The **HTTP Injector** sidebar page has Home, Log, Tools, and Help views. Home uses saved direct-TCP and HTTP-proxy profiles. Tools is independent of saved profiles: enter a target and choose system DNS, DNS over UDP, TCP, ICMP ping, TLS handshake/certificate verification, HTTP CONNECT, or ResponseChecker for a one-off check. ResponseChecker sends a single GET, HEAD, or OPTIONS request and reports the exact HTTP status line/code, response headers, resolved and connected IP addresses, elapsed time, HTTPS SNI/TLS details, and heuristic CDN indicators from response headers. Status codes are color-coded in live activity and diagnostic logs; 2xx is success, 3xx is a redirect/warning, and 4xx/5xx are errors. Expand a log entry to view full response details. Set-Cookie values are redacted; response bodies are not shown. POST, PUT, PATCH, DELETE, TRACE, and other potentially mutating or reflective methods are never sent. OPTIONS responses can reveal methods advertised by the server, but that is not a guarantee those methods are safe or usable. TCP checks can repeat at a configurable interval. Each check appears automatically in the live result log. A separate Payload Generator page previews fixed HTTP/1.1 CONNECT, GET, HEAD, and OPTIONS requests from validated destination fields. It uses fixed headers, validates request paths, and does not accept arbitrary payload text or custom headers; GET, HEAD, and OPTIONS are preview-only. HTTP CONNECT checks accept an optional Basic proxy login. Diagnostic logs can be searched, filtered, cleared, exported, and capped in Settings. Proxy passwords are held in memory for the current app session only and are not written to profile files.

UDP support is a single DNS A query sent to a chosen IP resolver; it is not a generic UDP port scanner. TLS checks validate the server certificate chain against bundled public roots, report the negotiated protocol and cipher, and close after the handshake. HTTP CONNECT checks also close after verification. None of these diagnostics create persistent forwarding or system-wide tunnels.

## sing-box configuration workspace

The sing-box page supports editing JSON, importing and exporting configuration files, saving configurations in local profiles, and starting or stopping a user-space sing-box process. Before launch, RustTunnel validates the JSON structure, rejects direct TUN inbounds, and runs `sing-box check`; process status and bounded stdout/stderr logs are shown live. Configurations are written temporarily to the app cache with owner-only permissions and removed when the process stops or exits. Closing the app also terminates the managed process on a best-effort basis.

TUN inbounds and system routing are intentionally excluded; this runtime does not configure system interfaces or routes. Use only configurations and endpoints you are authorized to run. The sing-box executable must be installed and available on `PATH`. Profile settings are stored as local JSON without encryption, so configurations containing passwords, keys, or tokens may be readable by other users with access to the account files. Structural validation is not a replacement for sing-box's own checker.

## Settings and About

Settings persist locally in the app webview and configure the diagnostic timeout, repeat-TCP interval, retained log limit, default Tools protocol, and startup page. The About page summarizes the app's diagnostics, profile workspace, dependencies, sing-box user-space runtime, and the lack of TUN/system routing support.

## Sharing `.rt` profiles

Use **Share encrypted .rt** on a profile card or **Share .rt** in HTTP Injector to export one profile. The export dialog lets you choose the filename, optionally set an expiration date, and optionally restrict import to a RustTunnel installation ID. Find and copy that ID on the **Device ID** page or in Settings on the recipient's install. Expiry is inclusive through the chosen local calendar date. Both expiry and device matching are checked locally, so they are not tamper-proof against a modified system clock or app storage. IDs are app-generated and are not hardware serials.

The header's **Import** shortcut accepts JSON backups and encrypted `.rt` files; **Export** downloads all saved profiles as an unencrypted JSON backup. `.rt` is a versioned RustTunnel JSON envelope encrypted with AES-256-GCM and a PBKDF2-SHA-256 passphrase-derived key. The recipient imports it from Profiles or the header and enters the passphrase; the app creates a fresh profile ID. Use a strong passphrase and send it separately from the file.

Injector and SSH passwords/private keys are included only inside the encrypted share file when they are present in the current session, and remain in memory for the recipient's current session after import. They are not written to the local profile file. Other profile settings are saved locally as JSON and can contain credentials (for example, in sing-box configuration). The existing JSON backup exports all saved profiles without encryption; use `.rt` for sharing one encrypted profile.
