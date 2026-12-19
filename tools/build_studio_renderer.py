"""Assemble the Desktop's Studio renderer (FD-107) for this machine from the host's pinned parts; does not sign it.

The app carries it beside its AI runtime: the server's Studio worker, a private browser, Node and
FFmpeg, listed in one manifest that tools/studio_renderer.mjs signs with the release key.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import tarfile

import build_host_ffmpeg
import build_host_studio
import build_host_windows_support
from build_host_database import download
from build_host_windows_support import BROWSER_LICENSE_SHA, BROWSER_LICENSE_URL
from build_runtime import BuildError, inventory
import stage_linux_host_browser
import stage_macos_host_browser

COMPONENT = "studio-renderer"
# The host's Node; its Windows build is pinned in build_host_windows_support.py.
NODE_VERSION = "26.11.1"
NODE_ARCHIVES = {
    ("macos", "aarch64"): ("darwin-arm64", "d916511b55965e91be7a88e17f88d895b6793ceaba3e6c9b194aefe51c2c65ac"),
    ("macos", "x86_64"): ("darwin-x64", "9a8129bd9ab08039793dd1143a7aedee6b5d60ac06592ad938d8bddf36142f3a"),
    ("linux", "aarch64"): ("linux-arm64", "170454fb022f5e9b5f6cc76c25fa32ef5100895be44eb04e92f9780591491bbf"),
    ("linux", "x86_64"): ("linux-x64", "15fc043a51a5783f2f4b634561091658f5a7f0e3db03f997dca3a8033a33e45b"),
}
MACOS_BROWSER = "156.0.8078.79-1.1"
MACOS_BROWSER_URL = (
    "https://github.com/ungoogled-software/ungoogled-chromium-macos/releases/download/"
    + MACOS_BROWSER + "/ungoogled-chromium_" + MACOS_BROWSER + "_{}-macos.dmg"
)
MACOS_BROWSER_SOURCE = "https://github.com/ungoogled-software/ungoogled-chromium-macos/tree/31f01756a43d55b2c4211e73ca329bfab4ebfcb2"
MACOS_BROWSERS = {
    "aarch64": ("arm64", "4ff3b084c49d2391aecdd3924ebd1bd7417fb1dd88e3da45891bee73f8e5c173"),
    "x86_64": ("x86_64", "152f0d67ab9301a2e6fa4d38b25e1382c0c74c72772d533ce7c4390e599a1db4"),
}
LINUX_BROWSER = Path(__file__).resolve().parent.parent / "runtime/studio-linux-browser.json"
DOWNLOAD_LIMIT = 384 * 1024**2


def host_target() -> tuple[str, str]:
    system = {"Darwin": "macos", "Linux": "linux", "Windows": "windows"}.get(platform.system())
    machine = {"arm64": "aarch64", "aarch64": "aarch64", "x86_64": "x86_64", "AMD64": "x86_64"}.get(platform.machine())
    if not system or not machine or (system, machine) == ("windows", "aarch64"):
        raise BuildError("studio_renderer_target_unsupported")
    return system, machine


def stage_node(target: tuple[str, str], work: Path, destination: Path) -> None:
    name, digest = NODE_ARCHIVES[target]
    folder = f"node-v{NODE_VERSION}-{name}"
    archive = work / "node.tar.gz"
    download(f"https://nodejs.org/dist/v{NODE_VERSION}/{folder}.tar.gz", archive, digest)
    destination.mkdir()
    # The archive's npm has links; only the interpreter and its notices are wanted.
    with tarfile.open(archive) as contents:
        for member, output in [("bin/node", "node"), ("LICENSE", "LICENSE")]:
            stream = contents.extractfile(f"{folder}/{member}")
            if stream is None:
                raise BuildError("studio_renderer_node_invalid")
            with stream, (destination / output).open("xb") as file:
                shutil.copyfileobj(stream, file)
    (destination / "node").chmod(0o755)


def linux_pins(machine: str) -> list[tuple[str, str, str]]:
    """(file name, URL, SHA-256) of every Debian package the browser is made from."""
    pins = json.loads(LINUX_BROWSER.read_text(encoding="utf-8"))
    return [
        (entry["path"].rsplit("/", 1)[-1], pins["archives"][entry["archive"]] + entry["path"], entry["sha256"])
        for entry in pins["packages"][machine]
    ]


def stage_linux_browser(machine: str, work: Path, destination: Path) -> None:
    packages = work / "packages"
    packages.mkdir()
    pins = linux_pins(machine)
    for name, url, digest in pins:
        download(url, packages / name, digest)
    stage_linux_host_browser.stage(packages, destination, {name: digest for name, _, digest in pins})


def stage_macos_browser(machine: str, work: Path, destination: Path) -> None:
    architecture, digest = MACOS_BROWSERS[machine]
    image, mount, app = work / "browser.dmg", work / "mount", work / "Chromium.app"
    download(MACOS_BROWSER_URL.format(architecture), image, digest, max_bytes=DOWNLOAD_LIMIT)
    mount.mkdir()
    subprocess.run(
        ["/usr/bin/hdiutil", "attach", "-readonly", "-nobrowse", "-mountpoint", mount, image],
        check=True, stdout=subprocess.DEVNULL,
    )
    try:
        # codesign refuses files with extended attributes; ditto drops them only with --norsrc.
        subprocess.run(["/usr/bin/ditto", "--norsrc", "--noextattr", "--noqtn", mount / "Chromium.app", app], check=True)
    finally:
        subprocess.run(["/usr/bin/hdiutil", "detach", "-force", mount], check=True, stdout=subprocess.DEVNULL)
    # A local signature, so that the app runs here; the factory signs it again with Developer ID.
    if subprocess.run(["/usr/bin/codesign", "--verify", "--strict", "--deep", app], capture_output=True).returncode:
        subprocess.run(
            ["/usr/bin/codesign", "--force", "--deep", "--preserve-metadata=entitlements", "--sign", "-", app],
            check=True,
        )
    stage_macos_host_browser.stage(app, destination)
    download(BROWSER_LICENSE_URL, destination / "LICENSE", BROWSER_LICENSE_SHA)
    (destination / "SOURCE.txt").write_text(MACOS_BROWSER_SOURCE + "\n", encoding="utf-8")


def write_manifest(root: Path, target: tuple[str, str], revision: str, media: dict) -> dict:
    """The list the app reads (src-tauri/src/studio_renderer.rs). Every entry point is a listed file."""
    payload = root / "payload"
    windows = target[0] == "windows"
    points = {
        "worker": "studio/tools/bundled-worker.mjs",
        "node": "node/node.exe" if windows else "node/node",
        "browser": "browser/chrome.exe" if windows else "browser/chrome-headless-shell",
        "ffmpeg": "media-tools/" + media["ffmpeg"],
        "ffprobe": "media-tools/" + media["ffprobe"],
    }
    # Windows ends the browser with the worker by itself (a job object).
    if not windows:
        points["guard"] = "studio/guard/studio-browser-guard"
    engine = json.loads((payload / "studio/engine-build.json").read_text(encoding="utf-8"))
    files = inventory(payload)
    if not set(points.values()) <= files.keys():
        raise BuildError("studio_renderer_entry_missing")
    manifest = {
        "schemaVersion": 1,
        "component": COMPONENT,
        "platform": target[0],
        "architecture": target[1],
        "sourceRevision": revision,
        "studioEngine": engine["upstreamCommit"],
        "entryPoints": points,
        "files": files,
    }
    save_manifest(root, manifest)
    return manifest


def save_manifest(root: Path, manifest: dict) -> None:
    (root / "manifest.json").write_text(
        json.dumps(manifest, sort_keys=True, separators=(",", ":")) + "\n", encoding="utf-8"
    )


def build(source: Path, revision: str, node: Path, work: Path, output: Path) -> dict:
    """`node` is the Node the Studio engine is built with; `work` and `output` must not exist."""
    target = host_target()
    source, node, work, output = (path.resolve() for path in [source, node, work, output])
    # `work` is removed at the end, with anything in it.
    if output.exists() or work.exists() or output.is_relative_to(work) or work.is_relative_to(output):
        raise BuildError("studio_renderer_output_invalid")
    work.mkdir(parents=True)
    output.mkdir(parents=True)
    payload = output / "payload"
    if target[0] == "windows":
        # In Git Bash the first tar is GNU's, which reads the drive of a Windows path as a remote host.
        os.environ["PATH"] = os.path.join(os.environ["SystemRoot"], "System32") + os.pathsep + os.environ["PATH"]
    build_host_studio.build(source, revision, node, work / "studio")
    shutil.move(work / "studio/studio-worker", payload)
    build_host_ffmpeg.build(source, revision, work / "media")
    media = json.loads((work / "media/qualification.json").read_text(encoding="utf-8"))["entryPoints"]
    shutil.move(work / "media/media", payload / "media-tools")
    if target[0] == "windows":
        build_host_windows_support.build(source, revision, payload / "studio", work / "support")
        for name in ["node", "browser"]:
            shutil.move(work / "support/support" / name, payload / name)
    else:
        stage_node(target, work, payload / "node")
        stage = stage_macos_browser if target[0] == "macos" else stage_linux_browser
        stage(target[1], work, payload / "browser")
        # Some parts are staged for their owner alone; an installed app is read by every user.
        for path in [payload, *payload.rglob("*")]:
            path.chmod(0o755 if path.is_dir() or path.stat().st_mode & 0o100 else 0o644)
    manifest = write_manifest(output, target, revision, media)
    shutil.rmtree(work, ignore_errors=True)
    return manifest


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    for name in ["source", "revision", "work", "output"]:
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--node", default=shutil.which("node"), help="the Node that builds the Studio engine")
    options = parser.parse_args()
    built = build(Path(options.source), options.revision, Path(options.node or "node"), Path(options.work), Path(options.output))
    total = sum(entry["bytes"] for entry in built["files"].values())
    print(f"Studio renderer {built['platform']}-{built['architecture']}: {len(built['files'])} files, {total / 1024**2:.0f} MiB, engine {built['studioEngine']}")
