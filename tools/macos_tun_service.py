"""Stage, verify, or recover the Qv2ray TUN LaunchDaemon from a macOS console."""

import argparse
import contextlib
import fcntl
import grp
import ipaddress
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

from tun_lab import XRAY_VERSION, read_service_status


LABEL = "org.qv2ray.tun"
FILES = Path("/usr/local/libexec/qv2ray-tun")
DAEMON = FILES / "qv2ray-tund"
XRAY = FILES / "xray"
PF_BACKUP = FILES / "pf.conf.before-qv2ray"
ACCOUNTS = FILES / "accounts.json"
PLIST = Path("/Library/LaunchDaemons") / f"{LABEL}.plist"
PF_CONFIG = Path("/private/etc/pf.conf")
RUNTIME = Path("/private/var/run/qv2ray-tun-state")
CONTROL = Path("/private/var/run/qv2ray-tun")
INSTALL_LOCK = Path("/private/var/run/qv2ray-tun-install.lock")
LAUNCHCTL = "/bin/launchctl"
PFCTL = "/sbin/pfctl"
DSCL = "/usr/bin/dscl"
SERVICE_NAMES = ("_qv2ray_xray", "_qv2ray_dns")
ENVIRONMENT = {"LC_ALL": "C", "PATH": "/usr/bin:/bin:/usr/sbin:/sbin"}
PF_STOCK_ANCHOR = b'anchor "com.apple/*"'
PF_MARKER = b'# Qv2ray TUN service\nanchor "org.qv2ray.tun" quick\n'


def run(*command, stdin=None, check=True, **options):
    return subprocess.run(
        command, input=stdin, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        env=ENVIRONMENT, timeout=30, check=check, **options,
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


def write_atomic(path, content, permissions, group=None):
    fd, name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as destination:
            destination.write(content)
            destination.flush()
            if group is not None:
                os.fchown(destination.fileno(), -1, group)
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
        raise ValueError("Expected one stock Apple filtering anchor in the PF configuration.")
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


def assert_first_anchor(rules):
    filter_lines = [
        b" ".join(line.split()) for line in rules.splitlines()
        if line.lstrip().startswith((b"anchor ", b"pass ", b"block ", b"match ", b"antispoof "))
    ]
    expected = b'anchor "org.qv2ray.tun" quick'
    if not filter_lines or filter_lines[0] not in (expected, expected + b" all"):
        raise ValueError("The Qv2ray anchor must be the first PF filter rule.")


def plan_accounts(args):
    if args.core_user or args.resolver_user:
        if not args.core_user or not args.resolver_user:
            raise ValueError("Supply both existing service users.")
        launchd_arguments(args)
        return []
    if not args.host_maintenance:
        raise ValueError("Supply both existing service users in the isolated VM.")
    args.core_user, args.resolver_user = SERVICE_NAMES
    owner = pwd.getpwnam(args.owner)
    if owner.pw_uid < 100:
        raise ValueError("Select a non-root local GUI owner.")
    used = set()
    for table, attribute in (("Users", "UniqueID"), ("Users", "PrimaryGroupID"), ("Groups", "PrimaryGroupID")):
        for line in run(DSCL, ".", "-list", f"/{table}", attribute).stdout.decode().splitlines():
            name, _, number = line.rpartition(" ")
            if name.rstrip() in SERVICE_NAMES:
                raise ValueError(f"A reserved Qv2ray account name already exists: {name.rstrip()}")
            used.add(int(number))
    free_ids = [entry for entry in range(499, 400, -1) if entry not in used]
    if len(free_ids) < len(SERVICE_NAMES):
        raise ValueError("No separate local service account IDs are available.")
    return [
        {"name": name, "id": uid, "userUUID": str(uuid.uuid4()).upper(), "groupUUID": str(uuid.uuid4()).upper()}
        for name, uid in zip(SERVICE_NAMES, free_ids)
    ]


def create_accounts(accounts):
    for account in accounts:
        name, uid = account["name"], str(account["id"])
        for path, identity, attributes in (
            (f"/Groups/{name}", account["groupUUID"], {"PrimaryGroupID": uid, "Password": "*"}),
            (f"/Users/{name}", account["userUUID"], {
                "UniqueID": uid, "PrimaryGroupID": uid, "UserShell": "/usr/bin/false",
                "NFSHomeDirectory": "/var/empty", "Password": "*", "IsHidden": "1",
            }),
        ):
            # Creating with the UUID in the same command makes partial staging recoverable.
            run(DSCL, ".", "-create", path, "GeneratedUID", identity)
            for key, value in attributes.items():
                run(DSCL, ".", "-create", path, key, value)


def remove_created_accounts():
    if not ACCOUNTS.exists():
        return
    if not is_root_controlled(ACCOUNTS) or not ACCOUNTS.is_file():
        raise ValueError("The service-account record is not owned by this installation.")
    accounts = json.loads(ACCOUNTS.read_bytes())
    for account in accounts:
        name = account["name"]
        if name not in SERVICE_NAMES:
            raise ValueError("Unexpected name in the service-account record.")
        for path, identity in ((f"/Users/{name}", account["userUUID"]), (f"/Groups/{name}", account["groupUUID"])):
            uuid.UUID(identity)
            result = run(DSCL, ".", "-read", path, "GeneratedUID", check=False)
            if result.returncode:
                if b"eDSRecordNotFound" in result.stdout + result.stderr:
                    continue
                result.check_returncode()
            if result.stdout.decode().strip() != f"GeneratedUID: {identity}":
                raise ValueError(f"The account record changed after staging: {path}")
            run(DSCL, ".", "-delete", path)
    ACCOUNTS.unlink()


def inspect_staging(args):
    if os.path.lexists(FILES) or os.path.lexists(PLIST):
        raise ValueError("A TUN installation already exists. Check or uninstall it first.")
    if not is_root_controlled(PF_CONFIG) or not PF_CONFIG.is_file():
        raise ValueError("The PF configuration must be a root-controlled regular file.")
    if not is_root_controlled(PLIST.parent):
        raise ValueError("The launchd job directory must be controlled by root.")
    if args.capture_prefixes:
        for item in args.capture_prefixes.split(","):
            if ipaddress.ip_network(item).prefixlen == 0:
                raise ValueError("Use specific test destination prefixes for limited-route verification.")
    original = PF_CONFIG.read_bytes()
    staged = stage_pf_anchor(original)
    assert_first_anchor(run(PFCTL, "-o", "none", "-nvf", "-", stdin=staged).stdout)
    accounts = plan_accounts(args)
    for executable in (args.daemon, args.xray):
        if not executable.is_file():
            raise ValueError(f"Missing executable: {executable}")
        if args.host_maintenance:
            run("/usr/bin/lipo", str(executable.resolve()), "-verify_arch", "arm64")
    return original, staged, accounts


def check_xray(uid, gid):
    result = run(str(XRAY), "version", user=uid, group=gid, extra_groups=[], cwd="/var/empty")
    if result.stdout.split()[:2] != [b"Xray", XRAY_VERSION.encode()]:
        raise ValueError(f"Stage Xray {XRAY_VERSION} for this build.")


def install(args):
    original, staged, accounts = inspect_staging(args)
    if args.action == "plan":
        print("PF parser and binary paths passed. The plan did not write files, install accounts, or load PF.")
        if accounts:
            print("Installer will create separate hidden Xray and DNS accounts.")
        return
    if args.host_maintenance and pwd.getpwnam(args.owner).pw_uid != Path("/dev/console").stat().st_uid:
        raise ValueError("Use the selected GUI owner's local macOS console.")

    pf_metadata = PF_CONFIG.stat()
    permissions = stat.S_IMODE(pf_metadata.st_mode)
    binaries = ((DAEMON, args.daemon.read_bytes()), (XRAY, args.xray.read_bytes()))
    make_private_installation_path()
    staged_pf = False
    try:
        write_atomic(PF_BACKUP, original, 0o600)
        if accounts:
            write_atomic(ACCOUNTS, json.dumps(accounts).encode(), 0o600)
            create_accounts(accounts)
        command = launchd_arguments(args)
        job = plistlib.dumps({
            "Label": LABEL,
            "ProgramArguments": command,
            "RunAtLoad": True,
            "KeepAlive": True,
            "AbandonProcessGroup": False,
            "ProcessType": "Background",
        })
        for path, content in binaries:
            write_atomic(path, content, 0o755)
        core = pwd.getpwnam(args.core_user)
        check_xray(core.pw_uid, core.pw_gid)
        if PF_CONFIG.read_bytes() != original:
            raise ValueError("The PF configuration changed during staging.")
        write_atomic(PF_CONFIG, staged, permissions, pf_metadata.st_gid)
        staged_pf = True
        write_atomic(PLIST, job, 0o644)
    except (OSError, KeyError, ValueError, subprocess.SubprocessError):
        if staged_pf and PF_CONFIG.read_bytes() == staged:
            write_atomic(PF_CONFIG, original, permissions, pf_metadata.st_gid)
        PLIST.unlink(missing_ok=True)
        for path, _ in binaries:
            path.unlink(missing_ok=True)
        remove_created_accounts()
        PF_BACKUP.unlink(missing_ok=True)
        FILES.rmdir()
        raise
    print(f"Staged {LABEL}. Original PF configuration saved at {PF_BACKUP}.")
    print("Reboot in the maintenance window, then run verify from the local console.")


def read_installed_job():
    for path in (FILES, DAEMON, XRAY, PLIST, PF_CONFIG):
        if not is_root_controlled(path):
            raise ValueError(f"The installed path is not controlled by root: {path}")
    if PF_CONFIG.read_bytes().count(PF_MARKER) != 1:
        raise ValueError("The staged PF configuration is missing the Qv2ray attachment.")
    job = plistlib.loads(PLIST.read_bytes())
    arguments = job["ProgramArguments"]
    if job["Label"] != LABEL or arguments[0] != str(DAEMON):
        raise ValueError("The staged LaunchDaemon does not match Qv2ray TUN.")
    return job


def verify():
    arguments = read_installed_job()["ProgramArguments"]
    check_xray(int(arguments[arguments.index("--core-uid") + 1]), int(arguments[arguments.index("--core-gid") + 1]))
    live_rules = run(PFCTL, "-sr").stdout
    filtering = (b" ".join(line.split()) for line in live_rules.splitlines())
    first_live_rule = next((line for line in filtering if line and not line.startswith(
        (b"scrub-anchor ", b"scrub ", b"no scrub "))), b"")
    expected = b'anchor "org.qv2ray.tun" quick'
    if first_live_rule not in (expected, expected + b" all"):
        raise ValueError("The Qv2ray anchor is not at the start of the live PF rules.")
    for line in run(PFCTL, "-v", "-s", "Interfaces").stdout.splitlines():
        fields = line.split(maxsplit=1)
        if len(fields) == 2 and b"skip" in fields[1].lower() and fields[0] != b"lo0":
            raise ValueError("An interface other than lo0 is configured to skip PF.")
    run(LAUNCHCTL, "print", f"system/{LABEL}")
    status = read_service_status()
    if status["state"] == "disabled" and run(PFCTL, "-a", LABEL, "-sr").stdout.strip():
        raise ValueError("The daemon reports disabled but its PF anchor contains rules.")
    print(json.dumps(status))
    if status["state"] != "disabled":
        raise ValueError("Disable the existing TUN session before starting maintenance verification.")


def stop_job():
    job = f"system/{LABEL}"
    registered = run(LAUNCHCTL, "print", job, check=False)
    if registered.returncode == 0:
        run(LAUNCHCTL, "bootout", job)
    elif b"Could not find service" not in registered.stderr:
        registered.check_returncode()


def use_full_routes():
    job = read_installed_job()
    arguments = job["ProgramArguments"]
    owner_uid = int(arguments[arguments.index("--owner-uid") + 1])
    if Path("/dev/console").stat().st_uid != owner_uid:
        raise ValueError("Use the selected GUI owner's local macOS console.")

    if run(LAUNCHCTL, "print", f"system/{LABEL}", check=False).returncode == 0:
        verify()
        if "--capture-prefixes" not in arguments:
            return
        stop_job()

    # Recheck after bootout in case the GUI enabled TUN concurrently.
    # A retry after an interrupted reload can proceed with the job absent.
    if run(PFCTL, "-a", LABEL, "-sr").stdout.strip() or (CONTROL / "protection-pending").exists() or any(
        (RUNTIME / name).exists() for name in ("intent.json", "pf.json", "tunnel.json")
    ):
        raise ValueError("Disable TUN or run local recovery before changing the capture routes.")

    if "--capture-prefixes" in arguments:
        start = arguments.index("--capture-prefixes")
        del arguments[start:start + 2]
        write_atomic(PLIST, plistlib.dumps(job), 0o644)
    run(LAUNCHCTL, "bootstrap", "system", str(PLIST))
    deadline = time.monotonic() + 5
    while True:
        try:
            read_service_status()
            break
        except OSError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.2)
    verify()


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
    if FILES.exists() and (not is_root_controlled(FILES) or not FILES.is_dir()):
        raise ValueError("The TUN installation directory is not controlled by root.")
    if PLIST.exists():
        if not is_root_controlled(PLIST) or plistlib.loads(PLIST.read_bytes()).get("ProgramArguments", [None])[0] != str(DAEMON):
            raise ValueError("The installed job does not match Qv2ray TUN.")
    if DAEMON.exists():
        stop_and_release()
    elif PLIST.exists() or any((RUNTIME / name).exists() for name in ("intent.json", "pf.json")):
        raise ValueError("Restore the installed recovery executable before removing the job.")
    if not is_root_controlled(PF_CONFIG):
        raise ValueError("The PF configuration is not controlled by root.")
    original = PF_CONFIG.read_bytes()
    matches = original.count(PF_MARKER)
    if matches > 1 or original.count(b'anchor "org.qv2ray.tun"') != matches:
        raise ValueError("The installed PF attachment was changed. Inspect the PF configuration before uninstalling.")
    if matches == 1:
        modified = original.replace(PF_MARKER, b"", 1)
        run(PFCTL, "-nvf", "-", stdin=modified)
        if PF_CONFIG.read_bytes() != original:
            raise ValueError("The PF configuration changed during uninstall.")
        pf_metadata = PF_CONFIG.stat()
        write_atomic(PF_CONFIG, modified, stat.S_IMODE(pf_metadata.st_mode), pf_metadata.st_gid)
    PLIST.unlink(missing_ok=True)
    DAEMON.unlink(missing_ok=True)
    XRAY.unlink(missing_ok=True)
    remove_created_accounts()
    PF_BACKUP.unlink(missing_ok=True)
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
    planning = subcommands.add_parser("plan", help="check staging inputs without making changes")
    for command in (staging, planning):
        command.add_argument("--daemon", type=Path, required=True)
        command.add_argument("--xray", type=Path, required=True)
        command.add_argument("--owner", required=True)
        command.add_argument("--core-user")
        command.add_argument("--resolver-user")
        command.add_argument("--probe-host", default="example.com")
        command.add_argument("--capture-prefixes", default="")
    verifying = subcommands.add_parser("verify", help="check the loaded service and PF attachment after reboot")
    full_routes = subcommands.add_parser("use-full-routes", help="reload the disabled job with full routes after limited-route testing")
    uninstalling = subcommands.add_parser("uninstall")
    recovery = subcommands.add_parser("recover", help="stop the job and release protection at the local console")
    recovery.add_argument("--anchor-only", action="store_true", help="clear only the installed Qv2ray PF rules without the daemon")
    for command in (staging, planning, verifying, full_routes, uninstalling, recovery):
        target = command.add_mutually_exclusive_group(required=True)
        target.add_argument("--isolated-macos-vm", action="store_true")
        target.add_argument("--host-maintenance", action="store_true")
    args = parser.parse_args()

    if sys.platform != "darwin" or (os.geteuid() != 0 and args.action != "plan"):
        parser.error("Use a macOS console and run privileged operations as root.")
    try:
        if args.action == "plan":
            install(args)
            return 0
        with installation_lock():
            if args.action == "install":
                install(args)
            elif args.action == "verify":
                verify()
            elif args.action == "use-full-routes":
                use_full_routes()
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
