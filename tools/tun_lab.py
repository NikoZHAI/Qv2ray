"""Qv2ray macOS TUN compatibility and packet-filter experiments."""

import argparse
from contextlib import contextmanager
import fcntl
import ipaddress
import json
import os
from pathlib import Path
import re
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
import uuid


PFCTL = "/sbin/pfctl"
ANCHOR = "com.apple/000-qv2ray-tun-lab"
LAB_DIRECTORY = Path("/private/var/run/qv2ray-tun-lab")
XRAY_VERSION = "26.11.9"
CONTROL_PROTOCOL = 2
CONTROL_SOCKET = "/var/run/qv2ray-tun/control.sock"
SERVICE_STATES = (
    "disabled", "enabling", "protected-awaiting-handover", "protected-connecting", "connected",
    "protected-offline", "disabling", "protection-unverified",
)


def vmess_baseline(profile, port):
    """Keep the existing VMess settings for the unprivileged compatibility check."""
    if set(profile) != {"outbounds"} or len(profile["outbounds"]) != 1:
        raise ValueError("Select a simple Qv2ray profile with exactly one outbound.")
    outbound = profile["outbounds"][0]
    if outbound.get("protocol") != "vmess":
        raise ValueError("The selected profile must use VMess.")
    if outbound.get("proxySettings") or outbound.get("sendThrough") not in (None, "", "0.0.0.0", "::"):
        raise ValueError("The selected profile uses an additional outbound or bind address.")
    servers = outbound["settings"]["vnext"]
    if len(servers) != 1 or len(servers[0]["users"]) != 1:
        raise ValueError("The selected profile must have one VMess server and one user.")
    server = servers[0]
    user = server["users"][0]
    if user.get("alterId", 0) != 0:
        raise ValueError("The selected VMess user must use AEAD (alterId 0).")
    try:
        uuid.UUID(user["id"])
    except (ValueError, TypeError, AttributeError):
        raise ValueError("The selected VMess user does not have a valid UUID.") from None
    if not isinstance(server.get("address"), str) or not server["address"].strip():
        raise ValueError("The selected VMess server needs an address.")
    if type(server.get("port")) is not int or not 1 <= server["port"] <= 65535:
        raise ValueError("The selected VMess server needs a valid port.")
    stream = outbound.get("streamSettings") or {}
    if (stream.get("wsSettings") or {}).get("useBrowserForwarding"):
        raise ValueError("WebSocket browser forwarding needs a separate compatibility check.")
    if (stream.get("tlsSettings") or {}).get("allowInsecure"):
        raise ValueError("The selected profile disables TLS verification.")
    # Keep the effective transport, TLS, and authentication fields as supplied.
    return {
        "log": {"loglevel": "none"},
        "inbounds": [{
            "tag": "qv2ray-lab-socks",
            "listen": "127.0.0.1",
            "port": port,
            "protocol": "socks",
            "settings": {"udp": True},
        }],
        "outbounds": [outbound],
    }


def check_vmess(args):
    if os.geteuid() == 0:
        raise ValueError("Run the VMess compatibility check as a normal user.")
    if not 1024 <= args.socks_port <= 65535:
        raise ValueError("Choose a SOCKS port between 1024 and 65535.")
    core = str(args.xray.resolve(strict=True))
    result = subprocess.run([core, "version"], capture_output=True, text=True, timeout=10, check=True)
    if not re.match(rf"^Xray {re.escape(XRAY_VERSION)}(?:\s|$)", result.stdout):
        raise ValueError(f"The compatibility baseline requires Xray {XRAY_VERSION}.")
    with args.profile.open(encoding="utf-8") as source:
        configuration = vmess_baseline(json.load(source), args.socks_port)
    with tempfile.TemporaryDirectory(prefix="qv2ray-vmess-lab-") as directory:
        path = Path(directory) / "profile.json"
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as destination:
            json.dump(configuration, destination)
        command = [core, "run", "-c", str(path)]
        checked = subprocess.run([*command, "-test"], capture_output=True, timeout=30)
        if checked.returncode:
            raise ValueError("Xray rejected the configuration. Review the transport and TLS options in the source profile.")
        print(f"Xray {XRAY_VERSION} accepted the VMess configuration.", flush=True)
        if args.run:
            print(f"Use SOCKS5 at 127.0.0.1:{args.socks_port} to test TCP and UDP. Ctrl-C stops the core.", flush=True)
            return subprocess.run(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode
    return 0


def probe_socks_udp(args):
    if not 1 <= args.socks_port <= 65535 or not 1 <= args.echo_port <= 65535:
        raise ValueError("Choose valid SOCKS and UDP echo ports.")
    target = ipaddress.IPv4Address(args.echo_address)
    probe = b"qv2ray-tun-lab:" + os.urandom(16)
    with socket.create_connection(("127.0.0.1", args.socks_port), timeout=5) as control:
        with control.makefile("rb") as reply:
            control.sendall(b"\x05\x01\x00")
            if reply.read(2) != b"\x05\x00":
                raise ValueError("The local SOCKS listener rejected the probe.")
            control.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
            if reply.read(4) != b"\x05\x00\x00\x01":
                raise ValueError("The local SOCKS listener did not open an IPv4 UDP association.")
            address = ipaddress.IPv4Address(reply.read(4))
            if not address.is_loopback and not address.is_unspecified:
                raise ValueError("The UDP listener must be on loopback.")
            relay_port, = struct.unpack("!H", reply.read(2))
            header = b"\x00\x00\x00\x01" + target.packed + struct.pack("!H", args.echo_port)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                udp.settimeout(5)
                udp.connect(("127.0.0.1", relay_port))
                udp.send(header + probe)
                if udp.recv(2048) != header + probe:
                    raise ValueError("UDP echo did not match the supplied target and nonce.")
    print("Received the expected UDP echo through SOCKS5.")
    return 0


def read_service_status():
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(2)
        connection.connect(CONTROL_SOCKET)
        connection.sendall(json.dumps({"version": CONTROL_PROTOCOL, "action": "status"}).encode() + b"\n")
        with connection.makefile("rb") as response:
            line = response.readline(65537)
    if not line.endswith(b"\n") or len(line) > 65536:
        raise ValueError("The TUN status reply is incomplete or too large.")
    reply = json.loads(line)
    if not isinstance(reply, dict):
        raise ValueError("The TUN helper did not return a usable status.")
    status = reply.get("status")
    if (reply.get("version") != CONTROL_PROTOCOL or reply.get("error") or
            not isinstance(status, dict) or status.get("state") not in SERVICE_STATES):
        raise ValueError("The TUN helper did not return a usable status.")
    return status


def service_status(args):
    if sys.platform != "darwin":
        raise ValueError("Query the TUN service on macOS.")
    if not 0 < args.timeout <= 120:
        raise ValueError("Choose a status waiting time between 1 and 120 seconds.")
    end = time.monotonic() + args.timeout
    while True:
        try:
            status = read_service_status()
            last = status["state"]
        except (OSError, ValueError):
            if not args.expect:
                raise
            status, last = None, "service-unavailable"
        if status and (not args.expect or last == args.expect):
            print(json.dumps({
                "observedAtUnix": time.time(),
                "state": last,
                "message": status.get("message", ""),
            }))
            return 0
        remaining = end - time.monotonic()
        if remaining <= 0:
            raise ValueError(f"Expected TUN state {args.expect}, last observed {last}.")
        time.sleep(min(remaining, 0.25))


def pf_rules(interface, prefixes):
    if not re.fullmatch(r"en[0-9]+", interface):
        raise ValueError("Choose the VM's physical-style Ethernet interface (for example, en0).")
    networks = sorted({ipaddress.ip_network(value) for value in prefixes}, key=str)
    rules = [
        "pass quick on lo0 all no state",
        f"pass out quick on {interface} inet proto udp from any port 68 to 255.255.255.255 port 67 no state",
        f"pass in quick on {interface} inet proto udp from any port 67 to any port 68 no state",
        f"pass out quick on {interface} inet6 proto udp from fe80::/10 port 546 to ff02::1:2 port 547 no state",
        f"pass in quick on {interface} inet6 proto udp from fe80::/10 port 547 to fe80::/10 port 546 no state",
        f"pass quick on {interface} inet6 proto ipv6-icmp from any to any icmp6-type {{ 133, 134, 135, 136 }} no state",
        "block drop out quick proto { tcp, udp } from any to any port { 53, 853 }",
    ]
    for network in networks:
        minimum = 24 if network.version == 4 else 64
        if network.prefixlen < minimum or network.is_multicast or network.is_loopback:
            raise ValueError("Provide only connected VM lab subnets (/24 or narrower for IPv4, /64 or narrower for IPv6).")
        family = "inet" if network.version == 4 else "inet6"
        rules.extend([
            f"pass out quick on {interface} {family} to {network} no state",
            f"pass in quick on {interface} {family} from {network} no state",
        ])
    # No filter state is created by an exception, so the rule set remains
    # authoritative for both address families after the pre-existing states go.
    rules.append('block drop quick all label "qv2ray-tun-lab-block"')
    return "\n".join(rules) + "\n"


def pf(*args, rules=None, check=True):
    result = subprocess.run(
        [PFCTL, *args], input=rules, text=True, capture_output=True, timeout=10,
    )
    if check and result.returncode:
        raise ValueError(f"pfctl {' '.join(args)} failed: {result.stderr.strip()}")
    return result


def release_filter():
    # Empty only the lab anchor and release only its own enable reference.
    pf("-a", ANCHOR, "-f", "-", rules="")
    token_path = LAB_DIRECTORY / "token"
    if token_path.is_file():
        token = token_path.read_text(encoding="ascii").strip()
        pf("-X", token)
        token_path.unlink()
    (LAB_DIRECTORY / "session").unlink(missing_ok=True)
    LAB_DIRECTORY.rmdir()


@contextmanager
def filter_lock():
    # The directory used for the token can be removed during a recovery. Keep
    # its lock inode separate so a runner and a recovery always serialize.
    lock_path = LAB_DIRECTORY.with_suffix(".lock")
    descriptor = os.open(lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "r+") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def run_pf_experiment(args):
    if sys.platform != "darwin" or os.geteuid() != 0:
        raise ValueError("Run the PF experiment as root inside an isolated macOS VM.")
    if not 15 <= args.seconds <= 180:
        raise ValueError("Choose an experiment duration between 15 and 180 seconds.")
    rules = pf_rules(args.interface, args.lan)
    if not args.activate:
        pf("-a", ANCHOR, "-n", "-f", "-", rules=rules)
        print("PF accepted the rule syntax. No rules were loaded.")
        return 0

    # Limit this experiment to the default macOS attachment and an empty stock
    # filter subtree. A production controller must handle ruleset coexistence.
    with filter_lock():
        active = pf("-sr").stdout.strip()
        if active != 'anchor "com.apple/*" all' or pf("-a", "com.apple/*", "-sr").stdout.strip():
            raise ValueError("The active PF ruleset must use the stock, otherwise empty Apple filter anchor.")
        LAB_DIRECTORY.mkdir(mode=0o700)
        marker = LAB_DIRECTORY / "session"
        session = str(uuid.uuid4())
        try:
            marker.write_text(session, encoding="ascii")
        except OSError:
            marker.unlink(missing_ok=True)
            LAB_DIRECTORY.rmdir()
            raise
    try:
        with filter_lock():
            if not marker.is_file() or marker.read_text(encoding="ascii") != session:
                raise ValueError("The lab session was cancelled before activation.")
            pf("-a", ANCHOR, "-n", "-f", "-", rules=rules)
            pf("-a", ANCHOR, "-f", "-", rules=rules)
            enabled = pf("-E")
            match = re.search(r"(?m)^\s*Token\s*:\s*([0-9]+)\s*$", enabled.stdout + enabled.stderr)
            if not match:
                raise ValueError("PF did not return an enable token. Inspect PF references from the VM console.")
            (LAB_DIRECTORY / "token").write_text(match[1], encoding="ascii")
            # The lab permits resetting all states in an isolated VM. Existing
            # state can otherwise allow established traffic to bypass new rules.
            pf("-F", "states")
        print(f"Lab filter active for {args.seconds} seconds. Use the VM console to recover.", flush=True)
        end = time.monotonic() + args.seconds
        while time.monotonic() < end:
            if not marker.is_file():
                raise ValueError("The lab filter was released.")
            time.sleep(min(0.25, max(0, end - time.monotonic())))
    finally:
        with filter_lock():
            if marker.is_file() and marker.read_text(encoding="ascii") == session:
                release_filter()
    print("Lab filter released.")
    return 0


def stop_on_signal(_signum, _frame):
    raise KeyboardInterrupt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subcommands = parser.add_subparsers(dest="action", required=True)
    vmess = subcommands.add_parser("vmess-check", help="check a node without system proxy or TUN")
    vmess.add_argument("--xray", type=Path, required=True)
    vmess.add_argument("--profile", type=Path, required=True)
    vmess.add_argument("--socks-port", type=int, default=10808)
    vmess.add_argument("--run", action="store_true")
    udp = subcommands.add_parser("socks-udp", help="check a controlled UDP echo endpoint via local SOCKS5")
    udp.add_argument("--socks-port", type=int, default=10808)
    udp.add_argument("--echo-address", required=True)
    udp.add_argument("--echo-port", type=int, required=True)
    service = subcommands.add_parser("service-status", help="read the macOS helper state for VM evidence")
    target = service.add_mutually_exclusive_group(required=True)
    target.add_argument("--isolated-macos-vm", action="store_true")
    target.add_argument("--host-maintenance", action="store_true")
    service.add_argument("--expect", choices=SERVICE_STATES)
    service.add_argument("--timeout", type=int, default=30)
    experiment = subcommands.add_parser("pf-experiment", help="check or temporarily load the lab filter")
    experiment.add_argument("--isolated-macos-vm", required=True, action="store_true")
    experiment.add_argument("--interface", required=True)
    experiment.add_argument("--lan", action="append", default=[])
    experiment.add_argument("--seconds", type=int, default=60)
    experiment.add_argument("--activate", action="store_true")
    cleanup = subcommands.add_parser("pf-release", help="recover after the lab runner is forcibly terminated")
    cleanup.add_argument("--isolated-macos-vm", required=True, action="store_true")
    args = parser.parse_args()
    signal.signal(signal.SIGTERM, stop_on_signal)
    signal.signal(signal.SIGHUP, stop_on_signal)
    try:
        if args.action == "vmess-check":
            return check_vmess(args)
        if args.action == "socks-udp":
            return probe_socks_udp(args)
        if args.action == "service-status":
            return service_status(args)
        if args.action == "pf-experiment":
            return run_pf_experiment(args)
        if sys.platform != "darwin" or os.geteuid() != 0:
            raise ValueError("Run cleanup as root at the isolated macOS VM console.")
        with filter_lock():
            if LAB_DIRECTORY.exists():
                release_filter()
        return 0
    except KeyboardInterrupt:
        return 130
    except (OSError, KeyError, TypeError, AttributeError, ValueError, struct.error, subprocess.SubprocessError) as error:
        # Profile parsing errors should never echo the user's node data.
        if args.action == "vmess-check" and not type(error) is ValueError:
            print("Unable to read the VMess profile or run the specified Xray executable.", file=sys.stderr)
        else:
            print(error, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
