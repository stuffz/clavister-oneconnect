# clavister-oneconnect

> **Unofficial.** This project is not affiliated with, endorsed by, or supported by Clavister AB. "Clavister" and "OneConnect" are trademarks of their respective owner and are used here only to describe which gateways this client can connect to.

A Linux VPN client for Clavister OneConnect and other AnyConnect-compatible gateways, built on `libopenconnect`. Clavister ships no Linux client; this one speaks the same protocol and shows you what the tunnel actually did — it reconciles the routes the gateway pushed against what the kernel installed, and reports split vs full tunnel, DNS, MTU, and whether DTLS came up.

Two binaries share one connection store: `oneconnect` (console, runs as root or with an ambient `CAP_NET_ADMIN`) and `oneconnect-gui` (Qt tray application, runs unprivileged — tun setup is delegated to a small pkexec-elevated helper).

## Install

- Arch: `make package` (runs `makepkg -si` on a copy of `packaging/arch/PKGBUILD`, so the tracked file is not rewritten)
- Ubuntu 24.04 and 26.04: `packaging/debian/build-deb.sh` builds one `.deb` for both into `dist/` (needs docker)

## Building

C++17, `libopenconnect`, `yaml-cpp`, `libsecret`, and Qt 6 Widgets for the GUI. Qt is optional: without it, `make` builds the console client and says so.

| Distro | Packages |
| ------ | -------- |
| Arch / CachyOS | `openconnect vpnc yaml-cpp qt6-base libsecret base-devel` |
| Debian / Ubuntu | `libopenconnect-dev vpnc-scripts libyaml-cpp-dev qt6-base-dev libsecret-1-dev build-essential` |
| Fedora | `openconnect-devel vpnc-script yaml-cpp-devel qt6-qtbase-devel libsecret-devel gcc-c++ make` |

```bash
make                # both binaries -> build/release/
make cli            # console client only, no Qt needed
make install        # into $PREFIX (default /usr/local)
make test           # QTest suite under tests/, via CMake and CTest
make container-test # the same inside the build image; nothing installs on the host
```

`vpnc-script` installs routes and DNS once the tunnel is up. Distros place it differently (`/etc/vpnc/` on Arch and Fedora, `/usr/share/vpnc-scripts/` on Debian and Ubuntu); the client searches both at connect time.

## Usage

```bash
oneconnect-gui                          # GUI, no sudo
sudo oneconnect --profile Work          # console, saved connection
sudo oneconnect --gateway vpn.example.com
oneconnect --list                       # what is saved; --help for the rest
```

For a service with no terminal, `--credentials-stdin` reads the password and the one-time code as the first two lines on stdin. It needs a profile with a username, sends each credential once, and never touches the keychain. `--ttl 12h` disconnects 12 hours after connecting, counting time suspended, and exits 0.

`oneconnect --status` needs no privileges and prints one JSON object with the same keys every time: `connected`, `lock_held`, `pid`, `profile`, `gateway`, `interface`, `connected_at`, `expires_at` and `seconds_left` (times in Unix seconds). Values that do not apply are `null`: everything after `pid` unless connected, `expires_at` and `seconds_left` without `--ttl`, `profile` for an ad-hoc connection. `"connected":false` with `"lock_held":true` means another instance holds the lock: the GUI, or a console client still logging in or disconnecting; `pid` names it when known. It exits 1 with nothing on stdout when it cannot ask the lock or read the session file. `sudo oneconnect --disconnect` sends SIGTERM to a connected console client and waits up to 10 s until it has said goodbye to the gateway and vpnc-script has cleaned up; it refuses the GUI and a client still logging in, and exits 1 when there is nothing to disconnect. The lock is an abstract unix socket, so `--status` must run in the host's network namespace; inside a container with its own network it always reports `"lock_held":false`.

```bash
printf '%s\n%s\n' "$password" "$otp" | sudo oneconnect --profile Work --credentials-stdin --ttl 12h
```

`oneconnect --serve SOCKET --profile Work --ttl 12h` runs as a daemon for a program to drive: on the unix socket it answers `status`, `connect` (followed by the password and the one-time code, one line each) and `disconnect`, each with one JSON line, and runs every connect as a console client of its own with `--credentials-stdin`. When the gateway refuses a login with HTTP 401 or 403, the reply names the code if one was asked for and the password otherwise, which is right for a gateway that checks each form as it arrives; a cancelled login or a network error is a plain `failed`. On Debian or Ubuntu, `sudo resources/linux/install-serve.sh --user NAME --gateway HOST --username NAME` builds the console client in a container, installs it with the profile, unit and polkit rule, and starts the service; `--help` lists the rest, and running it again changes only what differs. It needs a profile with a username and a fixed `interface:`, and root or an ambient `CAP_NET_ADMIN`; without root it also refuses to start unless its binary, the connections file, vpnc-script and `cafile` are root's all the way up (see [docs/PRIVILEGE.md](docs/PRIVILEGE.md)). A client has 5 s to send its request. [resources/linux/oneconnect.service](resources/linux/oneconnect.service) runs it as an ordinary user with that capability alone, and [50-oneconnect-serve.rules](resources/linux/50-oneconnect-serve.rules) lets that user set DNS on the VPN interface. `--connections PATH` reads saved connections from a file other than the one below. The protocol is in [src/core/serve_protocol.hpp](src/core/serve_protocol.hpp).

The console client asks the tunnel for fresh statistics every 2 s while connected, as the GUI does, so the DTLS watchdog ([docs/CLAVISTER.md](docs/CLAVISTER.md)) and the path MTU correction run there too.

Connections live in `~/.config/clavister-oneconnect/connections.yaml`, shared by both binaries — [connections.yaml.example](connections.yaml.example) documents every field. Passwords go to the desktop keychain when *Remember password* is on; one-time codes are never stored. A stored password is forgotten when the gateway rejects it, not when only the one-time code fails; *Forget saved password* in the connection editor removes it by hand.

In the route report, `missing` means the gateway pushed a route that `vpnc-script` failed to install, and `unexpected` is a route on the tunnel interface that was never pushed (often legitimate). The `/32` host route pinning the gateway to your physical interface is outside the tunnel interface and not listed.

Logging is always on, at `~/.local/state/clavister-oneconnect/oneconnect.log`. `--debug` mirrors everything to the console; `--trace` additionally dumps raw HTTP. Credentials are redacted from every log line, but redaction is a best-effort denylist — read a trace log before sharing it.

**Connect by hostname, never by IP.** Gateways with Clavister's *Host Name* restriction reject IP-addressed tunnel requests with a bare HTTP 500 *after* login succeeds — see [docs/CLAVISTER.md](docs/CLAVISTER.md).

## Documentation

- [docs/CLAVISTER.md](docs/CLAVISTER.md) — gateway quirks: the Host Name trap, the plasma-nm bug, logins over several forms, the DTLS rekey that strands the tunnel
- [docs/PRIVILEGE.md](docs/PRIVILEGE.md) — the unprivileged GUI and the helper split

## Licence

MIT. `libopenconnect` is LGPL-2.1 and dynamically linked. Icon attribution in [ATTRIBUTION.md](ATTRIBUTION.md).
