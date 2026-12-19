"""Stage Debian's pinned Chromium headless browser for the Ubuntu host and the Desktop renderer."""

import argparse
from pathlib import Path
import platform
import re
import shutil
import subprocess
from tempfile import TemporaryDirectory

from build_runtime import sha256
from stage_host_browser import stage_browser


PACKAGES = {
    "chromium-common_156.0.8078.79-1~deb12u1_amd64.deb": "22f8b358b96ee1afca2cefa496b303f29381cea846a3791b23128dee154e3b6b",
    "chromium-headless-shell_156.0.8078.79-1~deb12u1_amd64.deb": "9ce30e8db4ab49b7a4770df094fe8afdf9105263e5c477fc78f41761674599f8",
    "libdav1d6_1.0.0-2+deb12u1_amd64.deb": "197f08108242177aeae4c04aac11825c39b7d18598191ab769f910687ccb387f",
    "libflac12_1.4.2+ds-2_amd64.deb": "4d8431c274eef13ec9ee2c0bf988c34b4342367dec053b7f69a432525be5b1fe",
    "libjpeg62-turbo_1%3a2.1.5-2_amd64.deb": "95ec30140789a342add8f8371ed018924de51b539056522b66f207b25cba9cad",
}
# The name a program loads a library by, not the versioned file that name points to.
LIBRARY = re.compile(r"lib[^/]+\.so(\.\d+)?")
LAUNCHER = """#!/bin/sh
set -eu
here=${0%/*}
export LD_LIBRARY_PATH="$here/private-libs"
exec "$here/chromium-headless-shell" "$@"
"""


def stage(packages: Path, output: Path, pins: dict[str, str] = PACKAGES) -> None:
    """Every library in the pinned packages goes beside the browser; the rest are the system's."""
    machine = platform.machine()
    suffix = {"x86_64": "_amd64.deb", "aarch64": "_arm64.deb"}.get(machine)
    if platform.system() != "Linux" or not suffix or not all(name.endswith(suffix) for name in pins):
        raise ValueError("Expected a Linux build environment of the packages' architecture")
    archives = [packages / filename for filename in pins]
    for archive in archives:
        if archive.is_symlink() or not archive.is_file() or sha256(archive) != pins[archive.name]:
            raise ValueError(f"Unexpected Debian package: {archive.name}")

    with TemporaryDirectory() as directory:
        root = Path(directory)
        for archive in archives:
            subprocess.run(["dpkg-deb", "--extract", archive, root], check=True)
        browser = root / "usr/lib/chromium"
        libraries = browser / "private-libs"
        libraries.mkdir()
        # Ubuntu does not supply these exact Debian ABI variants.
        for path in sorted((root / f"usr/lib/{machine}-linux-gnu").rglob("*")):
            if LIBRARY.fullmatch(path.name) and path.is_file():
                shutil.copy2(path, libraries / path.name)
        notices = browser / "licenses"
        notices.mkdir()
        for archive in archives:
            package = archive.name.split("_", 1)[0]
            shutil.copy2(root / "usr/share/doc" / package / "copyright", notices / package)
        launcher = browser / "chrome-headless-shell"
        launcher.write_text(LAUNCHER, encoding="utf-8")
        launcher.chmod(0o755)
        stage_browser(browser, output, launcher.name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--packages", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    stage(args.packages, args.output)
