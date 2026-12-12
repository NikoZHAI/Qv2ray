"""Exercise the ordinary proxy directly from an expanded AIO installer on macOS."""
import argparse
import http.server
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import tempfile
import threading
import time
import uuid


def write_json(path, value):
    path.write_text(json.dumps(value), encoding="utf-8")


def free_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


class Echo(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(self.path.encode())

    def log_message(self, *_):
        pass


def subscription_runner(binary, work, app):
    # The CTest executable normally uses Homebrew Qt. Loading a second copy
    # through the packaged plugins makes QObject and plugin checks unreliable.
    runner = work / "subscriptions"
    shutil.copyfile(binary, runner)
    runner.chmod(0o700)
    changes = []
    for line in subprocess.check_output(["otool", "-L", runner], text=True).splitlines()[1:]:
        original = line.strip().split(" (compatibility version", 1)[0]
        if "/Qt" not in original or ".framework/" not in original:
            continue
        relative = Path(original).parts
        index = next(i for i, part in enumerate(relative) if part.startswith("Qt") and part.endswith(".framework"))
        packaged = app / "Contents/Frameworks" / Path(*relative[index:])
        if not packaged.is_file():
            raise RuntimeError(f"Missing Qt framework for subscription tests: {packaged.name}")
        changes.extend(["-change", original, "@loader_path/" + str(packaged.relative_to(work))])
    if changes:
        subprocess.run(["install_name_tool", *changes, runner], check=True)
        subprocess.run(["codesign", "--force", "--timestamp=none", "--sign", "-", runner], check=True)
    return runner


def reconnect_running(run_app, env, socks_port, destination):
    """Send both commands through the temporary profile's single-instance channel."""
    def send(option):
        subprocess.run([*run_app, option], env=env, check=True, timeout=10, capture_output=True)

    send("--disconnect")
    for _ in range(60):
        with socket.socket() as probe:
            probe.settimeout(0.2)
            if probe.connect_ex(("127.0.0.1", socks_port)):
                break
        time.sleep(0.1)
    else:
        raise RuntimeError("The running app did not close the ordinary proxy on --disconnect.")
    send("--reconnect")
    token = "/" + uuid.uuid4().hex
    for _ in range(40):
        reply = subprocess.run(["/usr/bin/curl", "--noproxy", "", "--max-time", "1", "-fsS",
                                "--socks5-hostname", f"127.0.0.1:{socks_port}",
                                f"http://127.0.0.1:{destination}{token}"], capture_output=True)
        if reply.stdout == token.encode():
            return
        time.sleep(0.25)
    raise RuntimeError("Warm --reconnect did not restore the packaged proxy.")


def smoke(pkg, work, recover=False, external_v2ray=None, legacy_server=False, stats_api=False, subscription_test=None,
          reconnect=False):
    subprocess.run(["/usr/sbin/pkgutil", "--expand-full", pkg, work / "expanded"], check=True)
    archive, = (work / "expanded").rglob("release.tar.gz")
    payload = work / "release"
    payload.mkdir()
    subprocess.run(["/usr/bin/tar", "-xzf", archive, "-C", payload], check=True)
    app = payload / "Qv2ray AIO.app"
    for artifact in (app, payload / "Qv2ray AIO Maintenance.app", payload / "qv2ray-tund", payload / "qv2ray-aio-maintain"):
        subprocess.run(["codesign", "--verify", "--strict", "--deep", artifact], check=True)
    executable = app / "Contents/MacOS/qv2ray-aio"
    plugins = app / "Contents/Resources/plugins"
    for name in ("BuiltinProtocolSupport", "BuiltinSubscriptionSupport"):
        plugin = plugins / f"libQvPlugin-{name}.so"
        if not plugin.is_file() or plugin.is_symlink():
            raise RuntimeError(f"The package lacks a self-contained {name} plugin.")
        subprocess.run(["codesign", "--verify", "--strict", plugin], check=True)
    # Qt 5 derives its single-instance shared-memory and socket names from TMPDIR.
    ipc = work / "ipc"
    ipc.mkdir(mode=0o700)
    app_env = dict(os.environ, TMPDIR=str(ipc), QV2RAY_AIO_CONFIG_PATH=str(work / "user"))
    app_env.pop("QV2RAY_RESOURCES_PATH", None)
    # A smoke profile must never contact the installed privileged TUN service.
    isolated = ["/usr/bin/sandbox-exec", "-p",
                '(version 1)(allow default)(deny file-read* (subpath "/private/var/run/qv2ray-aio-tun")'
                ' (subpath "/private/var/run/qv2ray-tun"))']
    core = app / "Contents/Resources/vcore/xray"
    if subscription_test:
        runner = subscription_runner(subscription_test.resolve(strict=True), work, app)
        subprocess.run([*isolated, runner], check=True, timeout=120,
                       env=dict(app_env, QV2RAY_TEST_PLUGIN_DIR=str(plugins), QV2RAY_TEST_XRAY=str(core)))
    run_app = [*isolated, executable]
    subprocess.run([*run_app, "--version"], env=app_env, check=True)
    user = work / "user"
    profile = user / "profile"
    (profile / "connections").mkdir(parents=True)
    node_id = str(uuid.uuid4())
    vmess_port, socks_port = free_port(), free_port()
    kernel = {"enableAPI": stats_api}
    if stats_api:
        kernel["statsPort"] = free_port()
    if external_v2ray:
        kernel["v2CorePath_macx"] = str(external_v2ray.resolve(strict=True))
    write_json(profile / "Qv2ray.conf", {
        "config_version": 14, "autoStartBehavior": 1,
        "autoStartId": {"connectionId": "test", "groupId": "000000000000" if recover else "local"},
        "kernelConfig": kernel,
        "uiConfig": {"quietMode": True, "startMinimized": True},
        "inboundConfig": {"useHTTP": False, "socksSettings": {"port": socks_port},
                          "systemProxySettings": {"setSystemProxy": False}},
        "defaultRouteConfig": {"connectionConfig": {"bypassLAN": False, "bypassCN": False, "bypassBT": False}},
    })
    if not recover:
        write_json(profile / "connections.json", {"test": {"displayName": "AIO local test"}})
        write_json(profile / "groups.json", {"local": {"connections": ["test"]}})
    write_json(profile / "routes.json", {})
    write_json(profile / "connections/test.qv2ray.json", {
        "outbounds": [{"protocol": "vmess", "settings": {"vnext": [
            {"address": "127.0.0.1", "port": vmess_port, "users": [{"id": node_id, "alterId": 0}]}
        ]}}]
    })
    with http.server.HTTPServer(("127.0.0.1", 0), Echo) as echo:
        destination = echo.server_port
        threading.Thread(target=echo.serve_forever, daemon=True).start()
        server = [core, "run", "-c", work / "node.json"]
        outbound = {"protocol": "freedom", "settings": {"finalRules": [
            {"action": "allow", "ip": ["127.0.0.1/32"], "port": str(destination)}, {"action": "block", "delay": 0}
        ]}}
        if legacy_server:
            # Older VMess wire formats cannot authenticate to the bundled Xray.
            # Pin the test server to the same loopback echo endpoint.
            server = [external_v2ray, "--config", work / "node.json"]
            outbound = {"protocol": "freedom", "settings": {"redirect": f"127.0.0.1:{destination}"}}
        write_json(work / "node.json", {
            "log": {"access": str(work / "access.log")},
            "inbounds": [{"listen": "127.0.0.1", "port": vmess_port, "protocol": "vmess",
                          "settings": {"clients": [{"id": node_id}]}}],
            "outbounds": [outbound],
        })
        with (work / "node.log").open("w") as node_log, (work / "app.log").open("w") as app_log:
            node = subprocess.Popen(server, stdout=node_log, stderr=subprocess.STDOUT)
            try:
                previous_total = 0
                for attempt in range(2 if recover or reconnect else 1):
                    command = run_app
                    if attempt and reconnect:
                        settings = json.loads((profile / "Qv2ray.conf").read_text())
                        if settings.get("lastConnectedMode") != 1 or settings.get("lastConnectedId") != settings["autoStartId"]:
                            raise RuntimeError("The ordinary node and mode were not saved together.")
                        # A successful startup must come from the explicit command alone.
                        settings["autoStartBehavior"] = 0
                        write_json(profile / "Qv2ray.conf", settings)
                        command = [*run_app, "--reconnect"]
                    app_process = subprocess.Popen(command, stdout=app_log, stderr=subprocess.STDOUT,
                                                   start_new_session=True, env=app_env)
                    try:
                        token = "/" + uuid.uuid4().hex
                        for _ in range(40):
                            reply = subprocess.run(["/usr/bin/curl", "--noproxy", "", "--max-time", "1", "-fsS",
                                                    "--socks5-hostname", f"127.0.0.1:{socks_port}",
                                                    f"http://127.0.0.1:{destination}{token}"], capture_output=True)
                            if reply.stdout == token.encode() and str(destination) in (work / "access.log").read_text():
                                if recover:
                                    groups = json.loads((profile / "groups.json").read_text())
                                    nodes = json.loads((profile / "connections.json").read_text())
                                    assert groups["000000000000"]["connections"].count("test") == 1 and "test" in nodes
                                if stats_api:
                                    # Let the one-second sampler poll after the request.
                                    time.sleep(2.5)
                                logs = (work / "app.log").read_text()
                                expected_core = "V2Ray" if external_v2ray else "Xray"
                                if logs.count("Starting " + expected_core + " ") < attempt + 1:
                                    raise RuntimeError(f"The expected {expected_core} core did not start.")
                                if "Unknown outbound type: vmess" in logs:
                                    raise RuntimeError("The packaged VMess handler did not register.")
                                for name in ("Builtin Protocol Support", "Builtin Subscription Support"):
                                    if logs.count(f'Loaded plugin: "{name}"') < attempt + 1:
                                        raise RuntimeError(f"The packaged {name} plugin did not load.")
                                if attempt and reconnect:
                                    reconnect_running(run_app, app_env, socks_port, destination)
                                    if (work / "app.log").read_text().count("Starting " + expected_core + " ") != 3:
                                        raise RuntimeError("Unexpected number of core starts during reconnect.")
                                    print("Cold and warm --reconnect restored the ordinary proxy.")
                                break
                            time.sleep(0.25)
                        else:
                            raise RuntimeError((work / "app.log").read_text()[-2000:])
                    finally:
                        try:
                            # Let Qt release the single-instance IPC objects
                            # before the temporary IPC directory disappears.
                            app_process.terminate()
                            code = app_process.wait(timeout=6)
                        except subprocess.TimeoutExpired:
                            try:
                                os.killpg(app_process.pid, signal.SIGKILL)
                            except ProcessLookupError:
                                pass
                            app_process.wait()
                            raise
                    if code != 0:
                        raise RuntimeError(f"The GUI exited abnormally after the request ({code}).")
                    if stats_api:
                        node_info = json.loads((profile / "connections.json").read_text())["test"]
                        total = sum(item.get("upLinkData", 0) + item.get("downLinkData", 0) for item in node_info.get("stats", []))
                        if total <= previous_total:
                            raise RuntimeError("Traffic counters were lost or did not increase across launches.")
                        previous_total = total
                        print("Persisted traffic bytes", total)
                    print("Packaged VMess connection passed on launch", attempt + 1)
            finally:
                node.terminate()
                node.wait(timeout=5)
                echo.shutdown()


if __name__ == "__main__":
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("pkg", type=Path)
    args.add_argument("--recover-index", action="store_true", help="recover a node without indexes and reconnect after restart")
    args.add_argument("--external-v2ray", type=Path, help="exercise an external V2Ray 4 or 5 client against the bundled Xray server")
    args.add_argument("--legacy-server", action="store_true", help="use the specified V2Ray 4 for the local VMess server as well")
    args.add_argument("--stats-api", action="store_true", help="check the statistics API and persisted traffic counters on exit")
    args.add_argument("--subscription-test", type=Path, help="run the subscriptions test binary against the extracted plugins")
    args.add_argument("--reconnect", action="store_true", help="verify cold and warm --reconnect through the packaged app")
    options = args.parse_args()
    if options.legacy_server and not options.external_v2ray:
        args.error("--legacy-server requires --external-v2ray pointing to V2Ray 4")
    package = options.pkg.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="qv-aio-smoke-", dir="/private/tmp") as scratch:
        smoke(package, Path(scratch), options.recover_index, options.external_v2ray, options.legacy_server, options.stats_api,
              options.subscription_test, options.reconnect)
