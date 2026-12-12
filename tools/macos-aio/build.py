"""Build the personal arm64 installer from a configured Qt build and the pinned Xray release."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import os
from pathlib import Path
import platform
import plistlib
import re
import shutil
import subprocess
import tempfile
import xml.etree.ElementTree as ET

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
MODULE = REPO / "src/platforms/macos/tun"
IMPORT = "github.com/Qv2ray/Qv2ray/src/platforms/macos/tun"
BASE = "/Library/PrivilegedHelperTools/org.qv2ray.aio"
APP = "Qv2ray AIO.app"
BUILTIN_PLUGINS = ("QvPlugin-BuiltinProtocolSupport", "QvPlugin-BuiltinSubscriptionSupport")


def run(*args, **kwargs):
    return subprocess.run(args, check=True, **kwargs)


def output(*args):
    return subprocess.check_output(args, text=True).strip()


def sign(path):
    run("codesign", "--force", "--timestamp=none", "--sign", "-", path, stdout=subprocess.DEVNULL)


def edit_plist(app, identifier, name, executable=None):
    path = app / "Contents/Info.plist"
    data = plistlib.loads(path.read_bytes())
    data.update(CFBundleIdentifier=identifier, CFBundleName=name, CFBundleDisplayName=name)
    data.pop("CFBundleURLTypes", None)
    if executable:
        data["CFBundleExecutable"] = executable
    path.write_bytes(plistlib.dumps(data))


def machos(app):
    result = []
    for file in app.rglob("*"):
        if file.is_symlink() or not file.is_file():
            continue
        with file.open("rb") as data:
            if data.read(4) in (bytes.fromhex("cffaedfe"), bytes.fromhex("cafebabe"), bytes.fromhex("cafebabf")):
                result.append(file)
    return result


def load_info(path):
    data = output("otool", "-arch", "arm64", "-l", path)
    paths = re.findall(r"cmd LC_RPATH\s+cmdsize \d+\s+path (.*?) \(offset", data)
    loads = re.findall(r"cmd LC_(?:LOAD_DYLIB|LOAD_WEAK_DYLIB|REEXPORT_DYLIB|LOAD_UPWARD_DYLIB)\s+cmdsize \d+\s+name (.*?) \(offset", data)
    return paths, loads


def relocate(app, brew):
    main = app / "Contents/MacOS/qv2ray-aio"
    libs = app / "Contents/Frameworks"
    checked = set()
    while pending := sorted(set(machos(app)) - checked):
        with ThreadPoolExecutor(8) as pool:
            for file, (paths, loads) in zip(pending, pool.map(load_info, pending)):
                flags = []
                for path in paths:
                    if path.startswith(("/opt/homebrew/", "/usr/local/", "/Users/", "/private/tmp/")):
                        flags.extend(["-delete_rpath", path])
                if file == main and "@executable_path/../Frameworks" not in paths:
                    flags.extend(["-add_rpath", "@executable_path/../Frameworks"])
                for dep in loads:
                    if dep.startswith(("/usr/lib/", "/System/Library/")):
                        continue
                    if dep.startswith("@rpath/"):
                        target = libs / dep.removeprefix("@rpath/")
                        if not target.exists():
                            source = brew / "lib" / target.name
                            if target.parent != libs or not source.is_file():
                                raise ValueError(f"Missing {dep} required by {file.name}")
                            shutil.copy2(source.resolve(), target)
                    else:
                        target = Path(dep.replace("@executable_path", str(main.parent)).replace("@loader_path", str(file.parent)))
                        if not target.exists() or not target.resolve().is_relative_to(app):
                            raise ValueError(f"External dependency {dep} in {file.name}")
                if flags:
                    file.chmod(file.stat().st_mode | 0o200)
                    run("install_name_tool", *flags, file)
                checked.add(file)
    for file in checked:
        if file != main and not any(part.endswith(".framework") for part in file.parts):
            sign(file)
    for framework in sorted(app.rglob("*.framework"), key=lambda path: -len(path.parts)):
        sign(framework)


def build(args, work):
    if platform.system() != "Darwin" or platform.machine() != "arm64":
        raise ValueError("Use the Apple Silicon macOS build host.")
    version = re.search(r'const XrayVersion = "([^"]+)"', (MODULE / "config.go").read_text())[1]
    if output(args.xray_dir / "xray", "version").split()[:2] != ["Xray", version]:
        raise ValueError(f"Expected Xray {version}.")
    # With Ninja and Qt 5, a .ui-only edit can generate a new header after
    # Ninja has already decided the corresponding object is up to date.
    run("cmake", "--build", args.qt_build, "--parallel", "5",
        "--target", "qv2ray_autogen", *(name + "_autogen" for name in BUILTIN_PLUGINS))
    run("cmake", "--build", args.qt_build, "--parallel", "5")
    payload = work / "release"
    payload.mkdir()
    original = payload / "qv2ray.app"
    run("ditto", args.qt_build / original.name, original)
    brew = Path(output("brew", "--prefix"))
    qt = Path(output("brew", "--prefix", "qt@5"))
    # Copying the app bypasses CMake's plugin install step. Both the protocol
    # editors and subscription decoders must be present in a clean install.
    plugins = original / "Contents/Resources/plugins"
    plugins.mkdir(parents=True, exist_ok=True)
    plugin_paths = [plugins / f"lib{name}.so" for name in BUILTIN_PLUGINS]
    for path in plugin_paths:
        source = args.qt_build / path.name
        if not source.is_file():
            raise FileNotFoundError(f"Required AIO plugin is missing: {source}")
        shutil.copy2(source, path)
    run(qt / "bin/macdeployqt", original, "-no-strip", *(f"-executable={path}" for path in plugin_paths))
    app = original.rename(payload / APP)
    (app / "Contents/MacOS/qv2ray").rename(app / "Contents/MacOS/qv2ray-aio")
    edit_plist(app, "org.qv2ray.aio", "Qv2ray AIO", "qv2ray-aio")
    relocate(app, brew)
    for path in plugin_paths:
        run("codesign", "--verify", "--strict", app / path.relative_to(original))
    core = app / "Contents/Resources/vcore"
    core.mkdir()
    for name in ("xray", "geoip.dat", "geosite.dat", "LICENSE"):
        shutil.copy2(args.xray_dir / name, core / name)
    shutil.copyfile(REPO / "LICENSE", app / "Contents/Resources/Qv2ray-LICENSE")
    notices = app / "Contents/Resources/Licenses"
    notices.mkdir()
    for origin in (qt, *(brew / "opt" / name for name in ("grpc", "protobuf", "abseil", "openssl@3", "webp"))):
        for path in origin.glob("LICENSE*"):
            if path.is_file():
                shutil.copyfile(path, notices / (origin.name + "-" + path.name))
    finder = payload / "Qv2ray AIO Maintenance.app"
    run("osacompile", "-o", finder, HERE / "Maintenance.applescript")
    edit_plist(finder, "org.qv2ray.aio.maintenance", "Qv2ray AIO Maintenance")
    sign(finder)
    digest = hashlib.sha256()
    for root in (MODULE, HERE, payload):
        for file in sorted(root.rglob("*")):
            if file.is_file() and not file.is_symlink() and "__pycache__" not in file.parts:
                digest.update(str(file.relative_to(root)).encode() + b"\0")
                digest.update(hashlib.sha256(file.read_bytes()).digest())
    build_id = digest.hexdigest()[:24]
    (app / "Contents/Resources/aio-build").write_text(build_id)
    sign(app)
    run("codesign", "--verify", "--deep", "--strict", app)
    flags = [
        f"-X '{IMPORT}.SocketPath=/var/run/qv2ray-aio-tun/control.sock'",
        f"-X '{IMPORT}.PFAnchor=org.qv2ray.aio.tun'",
        f"-X '{IMPORT}.xrayExecutable={BASE}/releases/{build_id}/{APP}/Contents/Resources/vcore/xray'",
        f"-X {IMPORT}.BuildID={build_id}",
        "-X main.runtimeDirectory=/var/run/qv2ray-aio-tun-state",
        f"-X main.releaseID={build_id}",
    ]
    for tool in ("qv2ray-tund", "qv2ray-aio-maintain"):
        run("go", "build", "-trimpath", "-ldflags", " ".join(flags), "-o", payload / tool, "./cmd/" + tool, cwd=MODULE)
        sign(payload / tool)
    scripts = work / "scripts"
    scripts.mkdir()
    shutil.copy2(HERE / "postinstall", scripts / "postinstall")
    run("/usr/bin/tar", "--no-mac-metadata", "-czf", scripts / "release.tar.gz", "-C", payload, ".")
    component = work / "AIO-component.pkg"
    run("pkgbuild", "--nopayload", "--identifier", "org.qv2ray.aio.installer", "--version", "2.7.0",
        "--scripts", scripts, component)
    distribution = work / "Distribution.xml"
    requirements = work / "requirements.plist"
    requirements.write_bytes(plistlib.dumps({"os": ["26.0"], "arch": ["arm64"]}))
    run("productbuild", "--synthesize", "--product", requirements, "--package", component, distribution)
    product = ET.parse(distribution)
    root = product.getroot()
    ET.SubElement(root, "title").text = "Qv2ray AIO"
    ET.SubElement(root, "domains", enable_anywhere="false", enable_currentUserHome="false", enable_localSystem="true")
    ET.SubElement(root, "conclusion", file="conclusion.html")
    product.write(distribution, encoding="utf-8", xml_declaration=True)
    resources = work / "installer-resources"
    resources.mkdir()
    (resources / "conclusion.html").write_text(
        '<html><head><meta charset="utf-8"></head><body><h2>打开 Qv2ray AIO</h2>'
        '<p>从「应用程序」打开 Qv2ray AIO，首次可复制旧版节点与订阅，或全新开始。'
        '普通代理可以立即使用。</p><p>请查看托盘中的 TUN 状态。如果提示待重启，请保存工作后自行重启。'
        '如果提示待修复，打开「Qv2ray AIO Maintenance」。</p></body></html>')
    pkg = work / "Qv2ray-AIO.pkg"
    run("productbuild", "--distribution", distribution, "--package-path", work, "--resources", resources, pkg)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    staged = args.output.with_suffix(".pkg.tmp")
    shutil.copyfile(pkg, staged)
    os.replace(staged, args.output)
    checksum = hashlib.sha256(args.output.read_bytes()).hexdigest()
    args.output.with_suffix(".pkg.sha256").write_text(f"{checksum}  {args.output.name}\n")
    print(f"{args.output}  ({build_id})")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qt-build", required=True, type=Path)
    parser.add_argument("--xray-dir", required=True, type=Path)
    parser.add_argument("--output", type=Path, default=REPO.parent / "dist/Qv2ray-AIO.pkg")
    with tempfile.TemporaryDirectory(prefix="qv2ray-aio-build-") as staging:
        build(parser.parse_args(), Path(staging).resolve())
