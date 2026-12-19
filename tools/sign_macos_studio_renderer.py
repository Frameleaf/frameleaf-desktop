"""Sign the Studio renderer's Mac code with Developer ID and list the signed files, before its manifest is sealed."""

import json
import os
from pathlib import Path
import plistlib
import subprocess
import sys
from tempfile import TemporaryDirectory

from build_runtime import inventory
from build_studio_renderer import save_manifest
from sign_macos_host_runtime import browser_archive, sign, sign_browser
from sign_macos_runtime import native_code


def sign_renderer(root: Path, identity: str) -> None:
    payload = root / "payload"
    manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
    if manifest["platform"] != "macos" or inventory(payload) != manifest["files"]:
        raise ValueError("Unsigned Studio renderer inventory changed")
    node = payload / manifest["entryPoints"]["node"]
    archive = payload / "browser/Chromium.zip"
    browser_archive(archive)
    with TemporaryDirectory() as folder:
        work = Path(folder).resolve()
        # Node and Chromium's renderer and GPU helpers compile code as they run.
        jit = work / "jit.plist"
        jit.write_bytes(plistlib.dumps({"com.apple.security.cs.allow-jit": True}))
        code = [payload / name for name in manifest["files"] if native_code(payload / name)]
        if node not in code:
            raise ValueError("Missing Mach-O Node")
        for path in code:
            sign(path, identity, entitlements=jit if path == node else None)
        subprocess.run(["/usr/bin/ditto", "-x", "-k", archive, work], check=True)
        sign_browser(work / "Chromium.app", identity, jit)
        signed = work / "Chromium.zip"
        subprocess.run(["/usr/bin/ditto", "-c", "-k", "--keepParent", work / "Chromium.app", signed], check=True)
        browser_archive(signed)
        # Written in place: the file keeps the mode it has in the payload.
        archive.write_bytes(signed.read_bytes())
    manifest["files"] = inventory(payload)
    save_manifest(root, manifest)


if __name__ == "__main__":
    sign_renderer(Path(sys.argv[1]).resolve(), os.environ["APPLE_SIGNING_IDENTITY"])
