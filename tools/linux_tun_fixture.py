"""Private VMess, echo and DNS fixtures for linux_tun_regression.sh."""

import argparse
import json
import os
from pathlib import Path
import socket
import socketserver
import struct
import threading


NODE_ID = "81798b79-794e-45fa-abe0-1ae17012c2ec"
NODE_PORT = 64666
ECHO_PORT = 8001
ECHO_IPV4 = "198.51.100.2"
ECHO_IPV6 = "2001:db8:27::2"
DNS_VIRTUAL_IP = "198.18.37.2"
DNS_ANSWERS = {1: socket.inet_aton("203.0.113.7"), 16: b"\x0dqv2ray-tunnel"}


def write_json(path, value):
    path.write_text(json.dumps(value), encoding="utf-8")


def configs(args):
    transport = {"network": args.transport}
    if args.transport == "ws":
        transport["wsSettings"] = {"path": "/qv2ray-lab"}
    elif args.transport == "grpc":
        transport["grpcSettings"] = {"serviceName": "qv2ray-lab"}
    if args.transport != "tcp":
        transport["security"] = "tls"
        transport["tlsSettings"] = {"serverName": "tunnel.example"}
    write_json(args.directory / "profile.json", {"outbounds": [{
        "protocol": "vmess",
        "settings": {"vnext": [{
            "address": "dial.example", "port": NODE_PORT, "users": [{"id": NODE_ID}],
        }]},
        "streamSettings": transport,
    }]})
    server_stream = dict(transport)
    if args.transport != "tcp":
        server_stream["tlsSettings"] = {"certificates": [{
            "certificateFile": str((args.certs / "cert.pem").resolve()),
            "keyFile": str((args.certs / "key.pem").resolve()),
        }]}
    write_json(args.directory / "server.json", {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "listen": "192.0.2.25", "port": NODE_PORT, "protocol": "vmess",
            "settings": {"clients": [{"id": NODE_ID}]},
            "streamSettings": server_stream,
        }],
        "outbounds": [{"protocol": "freedom", "settings": {"finalRules": [
            {"action": "allow", "ip": [f"{ECHO_IPV4}/32", f"{ECHO_IPV6}/128"], "port": "53,8001"},
            {"action": "block", "delay": 0},
        ]}}],
    })


def trust(args):
    # Go generates the production profile. Add the test certificate only to
    # this launch copy; no global trust store or verification flag changes.
    config = json.loads(args.config.read_text(encoding="utf-8"))
    tls = config["outbounds"][0]["streamSettings"]["tlsSettings"]
    tls["certificates"] = [{"usage": "verify", "certificateFile": str(args.cert.resolve())}]
    write_json(args.config, config)


def skip_dns_name(packet, cursor):
    while packet[cursor]:
        if packet[cursor] & 0xC0 == 0xC0:
            return cursor + 2
        cursor += packet[cursor] + 1
    return cursor + 1


def dns_response(packet):
    question_end = skip_dns_name(packet, 12) + 4
    kind, dns_class = struct.unpack("!HH", packet[question_end - 4:question_end])
    answer = DNS_ANSWERS.get(kind)
    header = packet[:2] + struct.pack("!HHHHH", 0x8180, 1, int(answer is not None), 0, 0)
    response = header + packet[12:question_end]
    if answer is not None:
        response += b"\xc0\x0c" + struct.pack("!HHIH", kind, dns_class, 0, len(answer)) + answer
    return response


def read_dns_frame(stream):
    size, = struct.unpack("!H", stream.read(2))
    packet = stream.read(size)
    if len(packet) != size:
        raise ValueError("truncated TCP DNS message")
    return packet


class UdpHandler(socketserver.BaseRequestHandler):
    def handle(self):
        packet, connection = self.request
        is_dns = self.server.server_address[1] == 53
        connection.sendto(dns_response(packet) if is_dns else packet, self.client_address)
        print(f"UDP {self.server.server_address[0]}:{self.server.server_address[1]}", flush=True)


class TcpHandler(socketserver.StreamRequestHandler):
    def handle(self):
        if self.server.server_address[1] == 53:
            answer = dns_response(read_dns_frame(self.rfile))
            self.wfile.write(struct.pack("!H", len(answer)) + answer)
        else:
            self.wfile.write(self.rfile.readline())
        print(f"TCP {self.server.server_address[0]}:{self.server.server_address[1]}", flush=True)


class Udp6Server(socketserver.ThreadingUDPServer):
    address_family = socket.AF_INET6


class Tcp6Server(socketserver.ThreadingTCPServer):
    address_family = socket.AF_INET6


def serve(_args):
    listeners = [
        socketserver.ThreadingUDPServer((ECHO_IPV4, ECHO_PORT), UdpHandler),
        socketserver.ThreadingTCPServer((ECHO_IPV4, ECHO_PORT), TcpHandler),
        Udp6Server((ECHO_IPV6, ECHO_PORT), UdpHandler),
        Tcp6Server((ECHO_IPV6, ECHO_PORT), TcpHandler),
        socketserver.ThreadingUDPServer((ECHO_IPV4, 53), UdpHandler),
        socketserver.ThreadingTCPServer((ECHO_IPV4, 53), TcpHandler),
    ]
    for listener in listeners:
        threading.Thread(target=listener.serve_forever, daemon=True).start()
    print("endpoints ready", flush=True)
    threading.Event().wait()


def check_echo(address, family):
    nonce = b"qv2ray-" + os.urandom(12).hex().encode() + b"\n"
    with socket.create_connection((address, ECHO_PORT), timeout=4) as tcp:
        tcp.sendall(nonce)
        with tcp.makefile("rb") as reply:
            if reply.readline() != nonce:
                raise ValueError(f"TCP echo mismatch at {address}")
    print(f"PASS IPv{4 if family == socket.AF_INET else 6} TCP echo")
    with socket.socket(family, socket.SOCK_DGRAM) as udp:
        udp.settimeout(4)
        udp.connect((address, ECHO_PORT))
        udp.send(nonce)
        if udp.recv(1500) != nonce:
            raise ValueError(f"UDP echo mismatch at {address}")
    print(f"PASS IPv{4 if family == socket.AF_INET else 6} UDP echo")


def check_dns(protocol, kind):
    ident = os.urandom(2)
    # A fresh name forces each route, including TCP A, past Xray's cache.
    label = os.urandom(8).hex().encode()
    query = (ident + struct.pack("!HHHHH", 0x0100, 1, 0, 0, 0)
             + bytes((len(label),)) + label + b"\x07example\x00" + struct.pack("!HH", kind, 1))
    if protocol == "udp":
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            udp.settimeout(4)
            udp.connect((DNS_VIRTUAL_IP, 53))
            udp.send(query)
            response = udp.recv(1500)
    else:
        with socket.create_connection((DNS_VIRTUAL_IP, 53), timeout=4) as tcp:
            tcp.sendall(struct.pack("!H", len(query)) + query)
            with tcp.makefile("rb") as reply:
                response = read_dns_frame(reply)
    flags, questions, answers = struct.unpack("!HHH", response[2:8])
    if response[:2] != ident or flags & 0x800F != 0x8000 or questions != 1 or answers != 1:
        raise ValueError(f"unexpected {protocol.upper()} DNS response for qtype {kind}: {response.hex()}")
    end_question = skip_dns_name(response, 12) + 4
    rr = skip_dns_name(response, end_question)
    rr_type, rr_class, _, size = struct.unpack("!HHIH", response[rr:rr + 10])
    if (response[12:end_question] != query[12:] or rr_type != kind or rr_class != 1
            or response[rr + 10:rr + 10 + size] != DNS_ANSWERS[kind]):
        raise ValueError(f"incorrect {protocol.upper()} DNS answer for qtype {kind}: {response.hex()}")
    print(f"PASS DNS {protocol.upper()} {'A' if kind == 1 else 'TXT'}")


def probe(_args):
    check_echo(ECHO_IPV4, socket.AF_INET)
    check_echo(ECHO_IPV6, socket.AF_INET6)
    for protocol in ("udp", "tcp"):
        for kind in DNS_ANSWERS:
            check_dns(protocol, kind)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    config = commands.add_parser("configs")
    config.add_argument("transport", choices=("tcp", "ws", "grpc"))
    config.add_argument("directory", type=Path)
    config.add_argument("certs", type=Path)
    cert = commands.add_parser("trust")
    cert.add_argument("config", type=Path)
    cert.add_argument("cert", type=Path)
    commands.add_parser("serve").set_defaults(handler=serve)
    commands.add_parser("probe").set_defaults(handler=probe)
    config.set_defaults(handler=configs)
    cert.set_defaults(handler=trust)
    args = parser.parse_args()
    args.handler(args)


if __name__ == "__main__":
    main()
