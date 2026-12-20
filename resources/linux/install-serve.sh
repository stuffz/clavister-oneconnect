#!/bin/sh
# Installs `oneconnect --serve` as a system service on Debian or Ubuntu, from
# this checkout, as resources/linux/oneconnect.service describes:
#
#   sudo resources/linux/install-serve.sh --user alex \
#       --gateway vpn.example.com --username alex [--cafile ca.crt]
#
# It builds the console client in a container of the host's own release (so
# no compiler lands on the host), installs the libraries that build links
# against, writes the root-owned profile, the unit and, unless DNS is left
# alone, the polkit rule, then enables the service. Run again to update: each
# file is rewritten only when it differs. A running daemon is restarted only
# with --restart, since a restart drops the tunnel.
#
# The build is of the committed tree (git archive HEAD), not the working copy.
set -eu

usage() {
    cat <<'EOF'
usage: sudo install-serve.sh --user NAME --gateway HOST --username NAME [options]

  --user NAME        the account the daemon runs as (the dashboard's user)
  --gateway HOST     the gateway's name, not its address
  --username NAME    the VPN login name
  --profile NAME     profile name (default Work)
  --interface NAME   tunnel interface (default vpn0)
  --cafile PATH      CA certificate for a gateway certificate from a private CA
  --ignore-dns       leave DNS alone: no polkit rule, ignore_dns in the profile
  --no-dtls          TLS only
  --ttl SPAN         disconnect after SPAN (default 12h)
  --binary PATH      install this oneconnect instead of building one
  --restart          restart a running daemon if anything changed
EOF
}

die() {
    echo "install-serve: $*" >&2
    exit 1
}

say() {
    echo "install-serve: $*"
}

REPO="$(cd "$(dirname "$0")/../.." && pwd)"
CONFIG_DIR=/etc/clavister-oneconnect
CONNECTIONS="$CONFIG_DIR/connections.yaml"
BINARY_TARGET=/usr/local/bin/oneconnect
UNIT_TARGET=/etc/systemd/system/oneconnect.service
RULE_TARGET=/etc/polkit-1/rules.d/50-oneconnect-serve.rules
UNIT_TEMPLATE="$REPO/resources/linux/oneconnect.service"
RULE_TEMPLATE="$REPO/resources/linux/50-oneconnect-serve.rules"
VPNC_SCRIPT=/usr/share/vpnc-scripts/vpnc-script
SOCKET=/run/clavister-oneconnect/control
SOCKET_WAIT_SECONDS=10
# The names the templates ship with, replaced on install.
TEMPLATE_USER=youruser
TEMPLATE_INTERFACE=vpn0
TEMPLATE_ARGS="--profile Work --ttl 12h"

service_user=""
gateway=""
username=""
profile=Work
interface=vpn0
cafile=""
dns=yes
dtls=true
ttl=12h
binary=""
restart=no

main() {
    parse "$@"
    check_values
    [ "$(id -u)" -eq 0 ] || die "run it as root (sudo)"
    [ -d /run/systemd/system ] || die "systemd is not running here"
    command -v apt-get >/dev/null || die "only Debian and Ubuntu (apt) are supported"

    work="$(mktemp -d)"
    trap 'rm -rf "$work"' EXIT
    changed=no

    install_packages
    install_binary
    install_profile
    install_unit
    install_rule
    start_service
}

parse() {
    while [ $# -gt 0 ]; do
        case "$1" in
            --user) service_user="${2-}"; shift ;;
            --gateway) gateway="${2-}"; shift ;;
            --username) username="${2-}"; shift ;;
            --profile) profile="${2-}"; shift ;;
            --interface) interface="${2-}"; shift ;;
            --cafile) cafile="${2-}"; shift ;;
            --ignore-dns) dns=no ;;
            --no-dtls) dtls=false ;;
            --ttl) ttl="${2-}"; shift ;;
            --binary) binary="${2-}"; shift ;;
            --restart) restart=yes ;;
            -h | --help) usage; exit 0 ;;
            *) usage >&2; die "unknown argument: $1" ;;
        esac
        shift
    done
}

# Every value lands in YAML, a unit's ExecStart or a JavaScript string, so
# each is held to characters that need no quoting in any of them.
check_values() {
    [ -n "$service_user" ] && [ -n "$gateway" ] && [ -n "$username" ] || { usage >&2; die "--user, --gateway and --username are required"; }
    matches "$service_user" '^[a-z_][a-z0-9_-]*$' || die "--user: not a user name: $service_user"
    id -u "$service_user" >/dev/null 2>&1 || die "--user: no such user: $service_user"
    matches "$gateway" '^[A-Za-z0-9.-]+(:[0-9]+)?$' || die "--gateway: not a host name: $gateway"
    ! matches "$gateway" '^[0-9.]+(:[0-9]+)?$' || die "--gateway: give the name, not an address (the Host header must match)"
    matches "$username" '^[A-Za-z0-9._@+-]+$' || die "--username: only letters, digits and ._@+- : $username"
    matches "$profile" '^[A-Za-z0-9._-]+$' || die "--profile: only letters, digits and ._- : $profile"
    matches "$interface" '^[A-Za-z0-9_-]{1,15}$' || die "--interface: not an interface name: $interface"
    matches "$ttl" '^[0-9]+[smhd]?$' || die "--ttl: not a span like 12h: $ttl"
    if [ -n "$cafile" ]; then
        [ -f "$cafile" ] || die "--cafile: no such file: $cafile"
        grep -q 'BEGIN CERTIFICATE' "$cafile" || die "--cafile: no certificate in $cafile"
        ! grep -q 'PRIVATE KEY' "$cafile" || die "--cafile: $cafile holds a private key"
    fi
    if [ -n "$binary" ]; then
        [ -x "$binary" ] || die "--binary: not an executable: $binary"
    fi
}

install_packages() {
    packages="vpnc-scripts"
    if [ -z "$binary" ]; then
        build_binary
        packages="$packages $(cat "$work/runtime-packages")"
    fi
    if [ "$dns" = yes ] && ! grep -q '^hosts:.*\bresolve\b' /etc/nsswitch.conf; then
        packages="$packages libnss-resolve"
    fi

    # Word splitting is wanted: one package per word.
    # shellcheck disable=SC2086
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends $packages >/dev/null
    say "packages: $packages"

    if ldd "${binary:-$work/oneconnect}" | grep -q 'not found'; then
        ldd "${binary:-$work/oneconnect}" | grep 'not found' >&2
        die "libraries missing for the binary"
    fi
    if [ "$dns" = yes ] && ! systemctl is-active --quiet systemd-resolved; then
        say "warning: systemd-resolved is not running, so vpnc-script cannot set DNS; use --ignore-dns or enable it"
    fi
}

# In a container of the host's release, so the binary links against the
# libraries the host has; the container also names their packages.
build_binary() {
    command -v docker >/dev/null || die "docker is needed to build (or pass --binary)"
    # shellcheck disable=SC1091
    image="$(. /etc/os-release && echo "$ID:$VERSION_ID")"
    say "building in $image from $(git -c safe.directory="$REPO" -C "$REPO" rev-parse --short HEAD)"

    git -c safe.directory="$REPO" -C "$REPO" archive HEAD | docker run --rm -i -v "$work":/out "$image" sh -c '
        set -e
        apt-get update -qq
        DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
            g++ make pkg-config libopenconnect-dev libyaml-cpp-dev libsecret-1-dev >/dev/null
        mkdir /w && tar -x -C /w && cd /w && make cli >/dev/null
        cp build/release/oneconnect /out/
        # ldd names /lib paths; on a merged /usr, packages list them under /usr/lib.
        for lib in $(ldd build/release/oneconnect | awk "/=> \\//{print \$3}"); do
            owner="$(dpkg -S "$lib" 2>/dev/null || dpkg -S "/usr$lib" 2>/dev/null)" \
                || { echo "no package owns $lib" >&2; exit 1; }
            echo "$owner" | head -n 1 | cut -d: -f1
        done > /tmp/owners
        sort -u /tmp/owners | tr "\n" " " > /out/runtime-packages'
    [ -s "$work/runtime-packages" ] || die "the build named no runtime packages"
}

install_binary() {
    put_file "${binary:-$work/oneconnect}" "$BINARY_TARGET" 0755
}

install_profile() {
    install -d -o root -g root -m 0755 "$CONFIG_DIR"

    ca_line=""
    if [ -n "$cafile" ]; then
        ca_target="$CONFIG_DIR/$(basename "$cafile")"
        put_file "$cafile" "$ca_target" 0644
        ca_line="    cafile: $ca_target"
    fi

    ignore_dns=false
    if [ "$dns" = no ]; then
        ignore_dns=true
    fi

    {
        echo "# Written by install-serve.sh. Root-owned: vpnc_script runs with"
        echo "# CAP_NET_ADMIN, so the daemon's user must not be able to edit it."
        echo "version: 1"
        echo ""
        echo "connections:"
        echo "  - name: $profile"
        echo "    gateway: $gateway"
        echo "    protocol: anyconnect"
        echo "    username: $username"
        echo "    interface: $interface"
        echo "    vpnc_script: $VPNC_SCRIPT"
        if [ -n "$ca_line" ]; then
            echo "$ca_line"
        fi
        echo "    dtls: $dtls"
        echo "    ignore_dns: $ignore_dns"
    } > "$work/connections.yaml"
    put_file "$work/connections.yaml" "$CONNECTIONS" 0644
}

install_unit() {
    grep -q "^User=$TEMPLATE_USER\$" "$UNIT_TEMPLATE" || die "the unit template has no User=$TEMPLATE_USER line"
    grep -q -- "$TEMPLATE_ARGS" "$UNIT_TEMPLATE" || die "the unit template has no '$TEMPLATE_ARGS'"

    sed -e "s/^User=$TEMPLATE_USER\$/User=$service_user/" \
        -e "s/$TEMPLATE_ARGS/--profile $profile --ttl $ttl/" \
        "$UNIT_TEMPLATE" > "$work/oneconnect.service"
    put_file "$work/oneconnect.service" "$UNIT_TARGET" 0644
    if [ "$wrote" = yes ]; then
        systemctl daemon-reload
    fi
}

# Only needed when vpnc-script sets DNS: it grants the daemon's user DNS on
# the interface, so with --ignore-dns an earlier copy is taken away.
install_rule() {
    if [ "$dns" = no ]; then
        if [ -e "$RULE_TARGET" ]; then
            rm -f "$RULE_TARGET"
            say "removed $RULE_TARGET (--ignore-dns)"
        fi

        return
    fi

    grep -q "var USER = \"$TEMPLATE_USER\";" "$RULE_TEMPLATE" || die "the polkit template has no USER line"
    grep -q "var INTERFACE = \"$TEMPLATE_INTERFACE\";" "$RULE_TEMPLATE" || die "the polkit template has no INTERFACE line"
    install -d -o root -g root -m 0755 "$(dirname "$RULE_TARGET")"
    sed -e "s/var USER = \"$TEMPLATE_USER\";/var USER = \"$service_user\";/" \
        -e "s/var INTERFACE = \"$TEMPLATE_INTERFACE\";/var INTERFACE = \"$interface\";/" \
        "$RULE_TEMPLATE" > "$work/rule"
    # The rule changes what the user may do, not what the daemon runs.
    service_changed="$changed"
    put_file "$work/rule" "$RULE_TARGET" 0644
    changed="$service_changed"
}

start_service() {
    systemctl enable --quiet oneconnect
    if ! systemctl is-active --quiet oneconnect; then
        systemctl start oneconnect
        say "started oneconnect"
    elif [ "$changed" = yes ] && [ "$restart" = yes ]; then
        systemctl restart oneconnect
        say "restarted oneconnect"
    elif [ "$changed" = yes ]; then
        say "oneconnect is running the old setup: sudo systemctl restart oneconnect (drops the tunnel)"
    fi

    waited=0
    until [ -S "$SOCKET" ]; do
        [ "$waited" -lt "$SOCKET_WAIT_SECONDS" ] || die "no socket at $SOCKET after ${SOCKET_WAIT_SECONDS}s: journalctl -u oneconnect"
        sleep 1
        waited=$((waited + 1))
    done
    say "listening on $SOCKET"
}

# Installs SOURCE as root-owned TARGET with MODE, only when it differs; sets
# wrote for this file and changed for the run.
put_file() {
    wrote=no
    if [ -f "$2" ] && cmp -s "$1" "$2"; then
        say "unchanged $2"

        return
    fi

    install -o root -g root -m "$3" "$1" "$2"
    wrote=yes
    changed=yes
    say "wrote $2"
}

matches() {
    printf '%s\n' "$1" | grep -Eq "$2"
}

main "$@"
