"""Observe SNI sent by Xray for the parser test's synthetic VMess profiles."""

import json
import socket
import ssl
import subprocess
import sys
import time


def observe(xray, outbound):
    server = outbound["settings"]["vnext"][0]
    if server["address"] != "127.0.0.1":
        raise ValueError("Only loopback nodes are supported")
    with socket.socket() as listener, socket.socket() as reserve:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(4)
        server["port"] = listener.getsockname()[1]
        reserve.bind(("127.0.0.1", 0))
        socks = reserve.getsockname()
        config = {"inbounds": [{"listen": socks[0], "port": socks[1], "protocol": "socks",
                                "settings": {"auth": "noauth"}}], "outbounds": [outbound]}
        reserve.close()
        process = subprocess.Popen([xray, "run", "-c", "stdin:"], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL)
        try:
            process.stdin.write(json.dumps(config).encode())
            process.stdin.close()
            for _ in range(100):
                try:
                    client = socket.create_connection(socks, timeout=2)
                    break
                except ConnectionRefusedError:
                    if process.poll() is not None:
                        raise RuntimeError("Xray exited before binding the test proxy")
                    time.sleep(0.02)
            else:
                raise RuntimeError("Xray did not bind the test proxy")
            with client:
                client.sendall(bytes.fromhex("050100"))
                if client.recv(2, socket.MSG_WAITALL) != bytes.fromhex("0500"):
                    raise RuntimeError("SOCKS greeting failed")
                client.sendall(bytes.fromhex("050100017f0000010050"))
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                seen = []

                def capture(_, name, __):
                    seen.append(name or "")
                    # End after ClientHello. No certificate or trust override is needed.
                    return ssl.ALERT_DESCRIPTION_ACCESS_DENIED

                context.set_servername_callback(capture)
                with listener.accept()[0] as peer:
                    peer.settimeout(3)
                    try:
                        context.wrap_socket(peer, server_side=True)
                    except ssl.SSLError:
                        if not seen:
                            raise
                return seen
        finally:
            process.terminate()
            try:
                process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


if __name__ == "__main__":
    for item in json.load(sys.stdin):
        result = observe(sys.argv[1], item["outbound"])
        if result != [item["expected"]]:
            raise RuntimeError(f"Expected SNI {item['expected']!r}, observed {result!r}")
