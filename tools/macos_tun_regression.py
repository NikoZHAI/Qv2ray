"""Send timestamped dual-stack echo and system DNS probes during a TUN test."""

import argparse
import concurrent.futures
import ipaddress
import json
import selectors
import socket
import sys
import threading
import time
import uuid


def observe(event, **details):
    print(json.dumps({"at": time.time(), "event": event, **details}), flush=True)


def family(address):
    return socket.AF_INET if address.version == 4 else socket.AF_INET6


def echo_tcp(connection, origin, address):
    with connection:
        connection.settimeout(10)
        try:
            with connection.makefile("rb") as stream:
                while payload := stream.readline(257):
                    if len(payload) > 256 or not payload.endswith(b"\n"):
                        return
                    observe("received", protocol="tcp", origin=origin[0], destination=str(address),
                            token=payload.decode("ascii").strip())
                    connection.sendall(payload)
        except (OSError, UnicodeError):
            pass


def echo_server(args):
    with selectors.DefaultSelector() as poll, concurrent.futures.ThreadPoolExecutor(max_workers=16) as workers:
        sockets = []
        try:
            for address in args.listen:
                for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
                    listener = socket.socket(family(address), kind)
                    sockets.append(listener)
                    if address.version == 6:
                        listener.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    listener.bind((str(address), args.port))
                    if kind == socket.SOCK_STREAM:
                        listener.listen(16)
                    poll.register(listener, selectors.EVENT_READ, (address, kind))
            observe("ready", addresses=[str(address) for address in args.listen], port=args.port)
            while True:
                for key, _ in poll.select():
                    listener = key.fileobj
                    address, kind = key.data
                    if kind == socket.SOCK_STREAM:
                        connection, origin = listener.accept()
                        workers.submit(echo_tcp, connection, origin, address)
                    else:
                        payload, origin = listener.recvfrom(257)
                        if len(payload) > 256 or not payload.endswith(b"\n") or not payload.isascii():
                            continue
                        observe("received", protocol="udp", origin=origin[0], destination=str(address),
                                token=payload.decode("ascii").strip())
                        listener.sendto(payload, origin)
        finally:
            for listener in sockets:
                listener.close()


def connect(address, port, kind):
    peer = socket.socket(family(address), kind)
    peer.settimeout(2)
    try:
        peer.connect((str(address), port))
    except OSError:
        peer.close()
        raise
    return peer


def send_probe(args, address, protocol, run_id, stop):
    persistent = protocol == "tcp-held"
    kind = socket.SOCK_DGRAM if protocol == "udp" else socket.SOCK_STREAM
    peer = None
    stream = None
    try:
        for sequence in range(args.rounds):
            if stop.is_set():
                return
            token = f"{run_id}.{address.version}.{protocol}.{sequence}"
            payload = (token + "\n").encode("ascii")
            observer = {"protocol": protocol, "destination": str(address), "token": token}
            observe("send", **observer, reused=peer is not None)
            try:
                if peer is None:
                    peer = connect(address, args.port, kind)
                    if kind == socket.SOCK_STREAM:
                        stream = peer.makefile("rb")
                peer.sendall(payload)
                result = stream.readline(257) if stream else peer.recv(257)
                if result != payload:
                    raise OSError("unexpected echo response")
                observe("reply", **observer)
            except OSError as error:
                observe("failed", **observer, error=str(error))
                if stream:
                    stream.close()
                    stream = None
                if peer:
                    peer.close()
                    peer = None
            finally:
                if not persistent and peer:
                    if stream:
                        stream.close()
                        stream = None
                    peer.close()
                    peer = None
            stop.wait(args.interval)
    finally:
        if stream:
            stream.close()
        if peer:
            peer.close()


def probe_dns(args, run_id, stop):
    for sequence in range(args.rounds):
        if stop.is_set():
            return
        name = f"{run_id}-{sequence}.{args.dns_zone.rstrip('.')}."
        observe("dns-query", name=name)
        try:
            # getaddrinfo uses macOS's application resolver and honors scoping.
            results = socket.getaddrinfo(name, None, type=socket.SOCK_STREAM)
            addresses = sorted({entry[4][0] for entry in results})
            observe("dns-reply", name=name, addresses=addresses, expected=str(args.dns_expect) in addresses)
        except socket.gaierror as error:
            observe("dns-failed", name=name, error=str(error))
        stop.wait(args.interval)


def collect(args):
    run_id = uuid.uuid4().hex[:12]
    observe("start", run=run_id)
    stop = threading.Event()
    with concurrent.futures.ThreadPoolExecutor(max_workers=7) as workers:
        futures = [
            workers.submit(send_probe, args, address, protocol, run_id, stop)
            for address in (args.ipv4, args.ipv6) for protocol in ("tcp-held", "tcp-new", "udp")
        ]
        if args.dns_zone:
            futures.append(workers.submit(probe_dns, args, run_id, stop))
        try:
            for future in futures:
                future.result()
        finally:
            stop.set()
    observe("end", run=run_id)


def parse_port(value):
    port = int(value)
    if not 0 < port <= 65535:
        raise argparse.ArgumentTypeError("Choose a port between 1 and 65535.")
    return port


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    peer = actions.add_parser("peer", help="log and echo TCP and UDP probe tokens")
    peer.add_argument("--listen", type=ipaddress.ip_address, required=True, action="append")
    peer.add_argument("--port", type=parse_port, required=True)
    check = actions.add_parser("probe", help="exercise pre-existing and new flows and the system resolver")
    check.add_argument("--ipv4", type=ipaddress.IPv4Address, required=True)
    check.add_argument("--ipv6", type=ipaddress.IPv6Address, required=True)
    check.add_argument("--port", type=parse_port, required=True)
    check.add_argument("--rounds", type=int, default=600)
    check.add_argument("--interval", type=float, default=0.5)
    check.add_argument("--dns-zone", help="controlled wildcard zone with an expected A or AAAA record")
    check.add_argument("--dns-expect", type=ipaddress.ip_address)
    args = parser.parse_args()
    try:
        if args.action == "peer":
            echo_server(args)
        else:
            if args.rounds < 1 or not 0.1 <= args.interval <= 60 or bool(args.dns_zone) != bool(args.dns_expect):
                parser.error("Provide a positive round count, interval of 0.1 to 60 seconds, and both DNS options or neither.")
            collect(args)
    except KeyboardInterrupt:
        return 130
    except OSError as error:
        print(error, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
