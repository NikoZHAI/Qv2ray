"""Stage or remove the Qv2ray TUN LaunchDaemon on an isolated macOS VM."""

import argparse
import contextlib
import fcntl
import grp
import json
import os
from pathlib import Path
import plistlib
import pwd
import re
import stat
import subprocess
import sys
import tempfile
import time
import uuid


LABEL = "org.qv2ray.tun"
FILES = Path("/usr/local/libexec/qv2ray-tun")
DAEMON = FILES / "qv2ray-tund"
XRAY = FILES / "xray"
PLIST = Path("/Library/LaunchDaemons") / f"{LABEL}.plist"
PF_CONFIG = Path("/private/etc/pf.conf")
RUNTIME = Path("/private/var/run/qv2ray-tun-state")
CONTROL = Path("/private/var/run/qv2ray-tun")
INSTALL_LOCK = Path("/private/var/run/qv2ray-tun-install.lock")
LAUNCHCTL = "/bin/launchctl"
PFCTL = "/sbin/pfctl"
ENVIRONMENT = {"LC_ALL": "C", "PATH": "/usr/bin:/bin:/usr/sbin:/sbin"}
PF_STOCK_ANCHOR = b'anchor "com.apple/*"'
PF_MARKER = b'# Qv2ray TUN service\nanchor "org.qv2ray.tun" quick\n'


def run(*command, stdin=None, check=True):
    return subprocess.run(
        command, input=stdin, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        env=ENVIRONMENT, timeout=30, check=check,
    )


def is_root_controlled(path):
    info = path.lstat()
    return info.st_uid == 0 and not info.st_mode & 0o022 and not stat.S_ISLNK(info.st_mode)


def make_private_installation_path():
    for parent in (Path("/usr"), Path("/usr/local"), FILES.parent):
        parent.mkdir(mode=0o755, exist_ok=True)
        if not parent.is_dir() or not is_root_controlled(parent):
            raise ValueError(f"Installation path must be controlled by root: {parent}")
    FILES.mkdir(mode=0o755)


def write_atomic(path, content, permissions):
    fd, name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as destination:
            destination.write(content)
            destination.flush()
            os.fchmod(destination.fileno(), permissions)
            os.fsync(destination.fileno())
        os.replace(name, path)
    finally:
        Path(name).unlink(missing_ok=True)


def stage_pf_anchor(original):
    if PF_MARKER in original or b'anchor "org.qv2ray.tun"' in original:
        raise ValueError("The TUN PF anchor is already configured.")
    lines = original.splitlines(keepends=True)
    matches = [index for index, line in enumerate(lines) if line.strip() == PF_STOCK_ANCHOR]
    if len(matches) != 1:
        raise ValueError("Expected one stock Apple filtering anchor in the VM's PF file.")
    lines.insert(matches[0], PF_MARKER)
    return b"".join(lines)


def launchd_arguments(args):
    users = [pwd.getpwnam(name) for name in (args.owner, args.core_user, args.resolver_user)]
    owner, core, resolver = users
    if len({user.pw_uid for user in users}) != 3 or any(user.pw_uid < 100 for user in users):
        raise ValueError("Select three distinct non-root local accounts.")
    for account in (core, resolver):
        if account.pw_shell not in ("/usr/bin/false", "/sbin/nologin") or account.pw_dir != "/var/empty":
            raise ValueError("The Xray and DNS accounts must be dedicated service accounts with no login shell.")
        group = grp.getgrgid(account.pw_gid)
        if account.pw_gid == 0 or any(member != account.pw_name for member in group.gr_mem):
            raise ValueError("Each TUN service account needs its own group.")
    if len({user.pw_gid for user in users}) != 3:
        raise ValueError("The Xray and DNS service accounts need groups separate from the login user.")
    command = [
        str(DAEMON), "--owner-uid", str(owner.pw_uid),
        "--core-uid", str(core.pw_uid), "--core-gid", str(core.pw_gid),
        "--dns-uid", str(resolver.pw_uid), "--dns-gid", str(resolver.pw_gid),
        "--probe-host", args.probe_host,
    ]
    if args.capture_prefixes:
        command.extend(("--capture-prefixes", args.capture_prefixes))
    return command


def install(args):
    if FILES.exists() or PLIST.exists():
        raise ValueError("A TUN installation already exists. Remove it first.")
    if not is_root_controlled(PF_CONFIG) or not PF_CONFIG.is_file():
        raise ValueError("The VM's PF configuration must be a root-controlled regular file.")
    if not is_root_controlled(PLIST.parent):
        raise ValueError("The launchd job directory must be controlled by root.")
    original = PF_CONFIG.read_bytes()
    permissions = stat.S_IMODE(PF_CONFIG.stat().st_mode)
    staged = stage_pf_anchor(original)
    parsed = run(PFCTL, "-o", "none", "-nvf", "-", stdin=staged)
    filter_lines = [
        b" ".join(line.split()) for line in parsed.stdout.splitlines()
        if line.lstrip().startswith((b"anchor ", b"pass ", b"block ", b"match ", b"antispoof "))
    ]
    expected = b'anchor "org.qv2ray.tun" quick'
    if not filter_lines or filter_lines[0] not in (expected, expected + b" all"):
        raise ValueError("Could not confirm from PF's parser that the TUN anchor is the first filter rule.")
    command = launchd_arguments(args)
    binaries = ((DAEMON, args.daemon.read_bytes()), (XRAY, args.xray.read_bytes()))
    job = plistlib.dumps({
        "Label": LABEL,
        "ProgramArguments": command,
        "RunAtLoad": True,
        "KeepAlive": True,
        "AbandonProcessGroup": False,
        "ProcessType": "Background",
    })
    make_private_installation_path()
    staged_pf = False
    try:
        for path, content in binaries:
            write_atomic(path, content, 0o755)
        # Keep the launchd file absent until its executable and PF attachment
        # are staged. The initial VM boot loads them through the normal OS path.
        if PF_CONFIG.read_bytes() != original:
            raise ValueError("The PF configuration changed during staging.")
        write_atomic(PF_CONFIG, staged, permissions)
        staged_pf = True
        write_atomic(PLIST, job, 0o644)
    except (OSError, ValueError):
        if staged_pf and PF_CONFIG.read_bytes() == staged:
            write_atomic(PF_CONFIG, original, permissions)
        PLIST.unlink(missing_ok=True)
        for path, _ in binaries:
            path.unlink(missing_ok=True)
        FILES.rmdir()
        raise
    print("Staged the TUN service and PF attachment. Reboot the isolated VM to load them.")


def stop_job():
    job = f"system/{LABEL}"
    registered = run(LAUNCHCTL, "print", job, check=False)
    if registered.returncode == 0:
        run(LAUNCHCTL, "bootout", job)
    elif b"Could not find service" not in registered.stderr:
        registered.check_returncode()


def stop_and_release():
    if not is_root_controlled(DAEMON) or not DAEMON.is_file():
        raise ValueError("The installed recovery executable is missing or not controlled by root.")
    stop_job()
    run(str(DAEMON), "--release-after-stop")


def release_anchor_only():
    if not is_root_controlled(PF_CONFIG) or PF_CONFIG.read_bytes().count(PF_MARKER) != 1:
        raise ValueError("Could not confirm the installed Qv2ray PF attachment.")
    stop_job()
    RUNTIME.mkdir(mode=0o700, exist_ok=True)
    if not is_root_controlled(RUNTIME) or not RUNTIME.is_dir() or RUNTIME.stat().st_mode & 0o077:
        raise ValueError("The TUN state directory must be root-owned and private.")
    descriptor = os.open(RUNTIME / "daemon.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "r+b") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        active = run(PFCTL, "-a", LABEL, "-sr").stdout
        for rule in active.splitlines():
            if rule.strip() and not rule.lstrip().startswith((b"pass ", b"block ")):
                raise ValueError("The Qv2ray PF anchor contains an unexpected rule.")
        tunnel_interfaces = set(re.findall(rb"\bon (utun[0-9]+)\b", active))
        end = time.monotonic() + 5
        while tunnel_interfaces.intersection(run("/sbin/ifconfig", "-l").stdout.split()):
            if time.monotonic() >= end:
                raise ValueError("A tunnel interface from the Qv2ray PF rules is still present.")
            time.sleep(0.2)
        boot = run("/usr/sbin/sysctl", "-n", "kern.bootsessionuuid").stdout.decode("ascii").strip()
        uuid.UUID(boot)
        # Keep an explicit disable request even if the native daemon or PF
        # reference record could not be read. A later launch must not re-arm.
        intent = json.dumps({"BootID": boot, "Intent": {"DisableRequested": True}})
        write_atomic(RUNTIME / "intent.json", intent.encode("utf-8"), 0o600)
        run(PFCTL, "-a", LABEL, "-o", "none", "-f", "-", stdin=b"")
        if run(PFCTL, "-a", LABEL, "-sr").stdout.strip():
            raise ValueError("Could not verify that the Qv2ray PF anchor is empty.")
        if CONTROL.exists():
            if not is_root_controlled(CONTROL) or not CONTROL.is_dir():
                raise ValueError("The TUN control directory is not controlled by root.")
            control_socket = CONTROL / "control.sock"
            if control_socket.exists() and not stat.S_ISSOCK(control_socket.lstat().st_mode):
                raise ValueError("The TUN control path does not contain a socket.")
            control_socket.unlink(missing_ok=True)
            (CONTROL / "protection-pending").unlink(missing_ok=True)
    print("The Qv2ray PF rules are empty. Inspect PF references separately if the original reference is unknown.")


def uninstall():
    if DAEMON.exists():
        stop_and_release()
    elif PLIST.exists() or any((RUNTIME / name).exists() for name in ("intent.json", "pf.json")):
        raise ValueError("Restore the installed recovery executable before removing the job.")
    if not is_root_controlled(PF_CONFIG):
        raise ValueError("The VM's PF configuration is not controlled by root.")
    original = PF_CONFIG.read_bytes()
    matches = original.count(PF_MARKER)
    if matches > 1 or original.count(b'anchor "org.qv2ray.tun"') != matches:
        raise ValueError("The installed PF attachment was changed. Inspect the VM's PF file before uninstalling.")
    if matches == 1:
        modified = original.replace(PF_MARKER, b"", 1)
        run(PFCTL, "-nvf", "-", stdin=modified)
        if PF_CONFIG.read_bytes() != original:
            raise ValueError("The VM's PF configuration changed during uninstall.")
        write_atomic(PF_CONFIG, modified, stat.S_IMODE(PF_CONFIG.stat().st_mode))
    PLIST.unlink(missing_ok=True)
    DAEMON.unlink(missing_ok=True)
    XRAY.unlink(missing_ok=True)
    if FILES.is_dir():
        FILES.rmdir()
    print("Removed the job and its rules. A reboot removes the empty PF attachment from the live root ruleset.")


@contextlib.contextmanager
def installation_lock():
    descriptor = os.open(INSTALL_LOCK, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "r+b") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subcommands = parser.add_subparsers(dest="action", required=True)
    staging = subcommands.add_parser("install")
    staging.add_argument("--daemon", type=Path, required=True)
    staging.add_argument("--xray", type=Path, required=True)
    staging.add_argument("--owner", required=True)
    staging.add_argument("--core-user", required=True)
    staging.add_argument("--resolver-user", required=True)
    staging.add_argument("--probe-host", default="example.com")
    staging.add_argument("--capture-prefixes", default="")
    uninstalling = subcommands.add_parser("uninstall")
    recovery = subcommands.add_parser("recover", help="stop the job and release protection at the VM console")
    recovery.add_argument("--anchor-only", action="store_true", help="clear only the installed Qv2ray PF rules without the daemon")
    for command in (staging, uninstalling, recovery):
        command.add_argument("--isolated-macos-vm", required=True, action="store_true")
    args = parser.parse_args()

    if sys.platform != "darwin" or os.geteuid() != 0:
        parser.error("Run from an administrator console inside an isolated macOS VM.")
    try:
        with installation_lock():
            if args.action == "install":
                install(args)
            elif args.action == "uninstall":
                uninstall()
            elif args.anchor_only:
                release_anchor_only()
            else:
                stop_and_release()
    except subprocess.CalledProcessError as err:
        print(err.stderr.decode(errors="replace").strip() or str(err), file=sys.stderr)
        return 1
    except (KeyError, OSError, ValueError, subprocess.TimeoutExpired) as err:
        print(err, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
