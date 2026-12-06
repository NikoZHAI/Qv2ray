#!/usr/bin/env bash
set -euo pipefail

if (( $# < 1 || $# > 2 )); then
    printf 'Usage: bash %s /path/to/xray [artifact-directory]\n' "$0" >&2
    exit 2
fi
if [[ $(uname -s) != Linux ]]; then
    printf 'Run this regression on a Linux test machine.\n' >&2
    exit 2
fi
for command in go ip nsenter openssl python3 readlink timeout unshare; do
    command -v "$command" >/dev/null || { printf 'Missing tool: %s\n' "$command" >&2; exit 2; }
done
[[ -c /dev/net/tun ]] || { printf '/dev/net/tun is unavailable.\n' >&2; exit 2; }
xray="$(realpath "$1")"
[[ -x $xray ]] || { printf 'Xray is not executable: %s\n' "$xray" >&2; exit 2; }
tool_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
module=github.com/Qv2ray/Qv2ray/src/platforms/macos/tun
module_dir="$(cd -- "$tool_dir/../src/platforms/macos/tun" && pwd)"
version="$(sed -n 's/^const XrayVersion = "\([^"]*\)"$/\1/p' "$module_dir/config.go")"
xray_banner="$(timeout 10s env -i PATH="$PATH" "$xray" version)"
[[ -n $version && $xray_banner == "Xray $version "* ]] ||
    { printf 'This checkout expects Xray %s.\n' "$version" >&2; exit 2; }

# Confirm that we can create a fresh network namespace before building the
# fixture generator. No network command is run in the parent namespace.
parent_namespace="$(readlink /proc/self/ns/net)"
unshare --net bash -e -c '[[ $(readlink /proc/self/ns/net) != "$1" ]]' _ "$parent_namespace"
umask 077
artifacts_root=${2:-${TMPDIR:-/tmp}}
mkdir -p -- "$artifacts_root"
artifacts="$(mktemp -d "$artifacts_root/qv2ray-linux-tun.XXXXXXXX")"
artifacts="$(realpath "$artifacts")"
scratch="$(mktemp -d "${TMPDIR:-/tmp}/qv2ray-linux-tun-work.XXXXXXXX")"
trap 'rm -rf -- "$scratch"' EXIT
printf 'Evidence directory: %s\n' "$artifacts"
{
    uname -sm
    go version
    printf '%s\n' "$xray_banner"
    sha256sum "$xray"
} > "$artifacts/environment.log"

# Reuse the same Go configuration generator that the macOS daemon calls.
(
    cd -- "$scratch"
    printf 'module qv2ray-tun-regression\n\ngo 1.22\n\nrequire %s v0.0.0\n' "$module" > go.mod
    go mod edit -replace "$module=$module_dir"
    cat > main.go <<'GO'
package main

import (
    "io"
    "log"
    "net/netip"
    "os"

    "github.com/Qv2ray/Qv2ray/src/platforms/macos/tun"
)

func main() {
    profile, err := io.ReadAll(os.Stdin)
    if err != nil {
        log.Fatal(err)
    }
    node, err := tun.ParseProfile(profile)
    if err != nil {
        log.Fatal(err)
    }
    config, err := node.XrayConfig(tun.TunnelConfig{
        Interface: "utun27", PhysicalInterface: "en0",
        NodeAddress: netip.MustParseAddr("192.0.2.25"),
        DNSAddress: netip.MustParseAddr("198.18.37.2"),
        DNSUpstreams: []netip.Addr{netip.MustParseAddr("198.51.100.2")},
    })
    if err != nil {
        log.Fatal(err)
    }
    if _, err := os.Stdout.Write(config); err != nil {
        log.Fatal(err)
    }
}
GO
    go build -o "$scratch/generate-profile" .
) > "$artifacts/build.log" 2>&1 || { cat "$artifacts/build.log" >&2; exit 1; }

openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=tunnel.example \
    -addext subjectAltName=DNS:tunnel.example -keyout "$scratch/key.pem" \
    -out "$scratch/cert.pem" > "$artifacts/openssl.log" 2>&1

for transport in tcp ws grpc; do
    case_dir="$scratch/$transport"
    logs="$artifacts/$transport"
    mkdir -- "$case_dir" "$logs"
    fixture="$tool_dir/linux_tun_fixture.py"
    python3 "$fixture" configs "$transport" "$case_dir" "$scratch"
    "$scratch/generate-profile" < "$case_dir/profile.json" > "$case_dir/client.json"
    if [[ $transport != tcp ]]; then
        python3 "$fixture" trust "$case_dir/client.json" "$scratch/cert.pem"
    fi
    printf '\n=== %s ===\n' "$transport"
    timeout --kill-after=5s 45s unshare --net bash -se -- \
        "$parent_namespace" "$case_dir" "$logs" "$xray" "$fixture" 2>&1 <<'ISOLATED' | tee "$logs/probes.log"
set -euo pipefail
parent_namespace=$1
case_dir=$2
logs=$3
xray=$4
fixture=$5
namespace="$(readlink /proc/self/ns/net)"
[[ $namespace != "$parent_namespace" ]]

children=()
cleanup() {
    if (( ${#children[@]} )); then
        kill "${children[@]}" 2>/dev/null || true
        wait "${children[@]}" 2>/dev/null || true
    fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
unshare --net sleep 60 & peer=$!
children+=("$peer")
peer_namespace=
for ((attempt=0; attempt<80; attempt++)); do
    peer_namespace="$(readlink "/proc/$peer/ns/net" 2>/dev/null || true)"
    if [[ -n $peer_namespace && $peer_namespace != "$namespace" && $peer_namespace != "$parent_namespace" ]]; then
        break
    fi
    sleep 0.1
done
[[ -n $peer_namespace && $peer_namespace != "$namespace" && $peer_namespace != "$parent_namespace" ]]

ip link set lo up
ip link add en0 type veth peer name labpeer
ip link set labpeer netns "$peer"
ip addr add 192.0.2.1/24 dev en0
ip link set en0 up
nsenter -t "$peer" -n ip link set lo up
nsenter -t "$peer" -n ip addr add 192.0.2.25/24 dev labpeer
nsenter -t "$peer" -n ip link set labpeer up
nsenter -t "$peer" -n ip addr add 198.51.100.2/32 dev lo
nsenter -t "$peer" -n ip -6 addr add 2001:db8:27::2/128 dev lo nodad

nsenter -t "$peer" -n python3 "$fixture" serve > "$logs/endpoint.log" 2>&1 & endpoint=$!
children+=("$endpoint")
nsenter -t "$peer" -n env -i PATH="$PATH" "$xray" run -c "$case_dir/server.json" > "$logs/server.log" 2>&1 & server=$!
children+=("$server")
env -i PATH="$PATH" "$xray" run -c "$case_dir/client.json" > "$logs/client.log" 2>&1 & client=$!
children+=("$client")
ready=false
for ((attempt=0; attempt<80; attempt++)); do
    kill -0 "$endpoint" "$server" "$client" 2>/dev/null || break
    if ip link show utun27 >/dev/null 2>&1 &&
        grep -q '^endpoints ready$' "$logs/endpoint.log" &&
        grep -q 'core: Xray .* started' "$logs/server.log"; then
        ready=true
        break
    fi
    sleep 0.1
done
if [[ $ready != true ]]; then
    printf 'The TUN client, VMess server or echo endpoints failed to start.\n' >&2
    tail -n 20 "$logs/client.log" "$logs/server.log" "$logs/endpoint.log" >&2
    exit 1
fi

ip addr add 198.18.37.1 peer 198.18.37.2 dev utun27
ip link set utun27 up
ip route add 198.51.100.2/32 dev utun27
ip -6 addr add fd27::1/64 dev utun27 nodad
ip -6 route add 2001:db8:27::2/128 dev utun27
ip route get 192.0.2.25 | grep -F 'dev en0 '
ip route get 198.51.100.2 | grep -F 'dev utun27 '
ip -6 route get 2001:db8:27::2 | grep -F 'dev utun27 '
python3 "$fixture" probe
ISOLATED
done
printf '\nPASS Linux TUN regression (TCP, WebSocket+TLS, gRPC+TLS)\n'
