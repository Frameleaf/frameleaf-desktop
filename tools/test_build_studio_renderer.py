import hashlib
import io
import json
import os
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

import build_studio_renderer as renderer
from build_runtime import BuildError
from stage_linux_host_browser import LIBRARY

ENGINE = "4" * 40
MEDIA = {"ffmpeg": "bin/ffmpeg", "ffprobe": "bin/ffprobe"}


class StudioRendererTests(unittest.TestCase):
    def payload(self, root, windows=False):
        names = ["studio/tools/bundled-worker.mjs", *("media-tools/" + name for name in MEDIA.values())]
        names += ["node/node.exe", "browser/chrome.exe"] if windows else [
            "node/node", "browser/chrome-headless-shell", "studio/guard/studio-browser-guard"]
        for name in names:
            (root / "payload" / name).parent.mkdir(parents=True, exist_ok=True)
            (root / "payload" / name).write_bytes(b"fixture")
        (root / "payload/studio/engine-build.json").write_text(json.dumps({"upstreamCommit": ENGINE}))

    def test_manifest_lists_every_file_and_the_engine(self):
        for target in [("macos", "aarch64"), ("linux", "x86_64"), ("windows", "x86_64")]:
            with self.subTest(target=target), tempfile.TemporaryDirectory() as folder:
                root = Path(folder)
                windows = target[0] == "windows"
                self.payload(root, windows)
                manifest = renderer.write_manifest(root, target, "a" * 40, MEDIA)
                self.assertEqual(json.loads((root / "manifest.json").read_text()), manifest)
                self.assertEqual((manifest["platform"], manifest["architecture"]), target)
                self.assertEqual(manifest["studioEngine"], ENGINE)
                self.assertEqual("guard" in manifest["entryPoints"], not windows)
                self.assertLessEqual(set(manifest["entryPoints"].values()), set(manifest["files"]))

    def test_the_output_may_not_share_a_folder_with_the_work(self):
        with tempfile.TemporaryDirectory() as folder, \
                patch.object(renderer, "host_target", return_value=("linux", "x86_64")):
            root = Path(folder)
            for work, output in [("work", "work/out"), ("out/work", "out"), ("same", "same")]:
                with self.subTest(work=work), self.assertRaisesRegex(BuildError, "studio_renderer_output_invalid"):
                    renderer.build(root, "a" * 40, root / "node", root / work, root / output)
            self.assertEqual(list(root.iterdir()), [])

    def test_a_missing_part_is_refused(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            self.payload(root)
            (root / "payload/browser/chrome-headless-shell").unlink()
            with self.assertRaisesRegex(BuildError, "studio_renderer_entry_missing"):
                renderer.write_manifest(root, ("linux", "x86_64"), "a" * 40, MEDIA)
            self.assertFalse((root / "manifest.json").exists())

    def test_node_is_taken_from_its_pinned_archive_without_npm(self):
        stream = io.BytesIO()
        with tarfile.open(fileobj=stream, mode="w:gz") as archive:
            for name, data in {"bin/node": b"interpreter", "LICENSE": b"notices", "lib/npm.js": b"npm"}.items():
                member = tarfile.TarInfo(f"node-v{renderer.NODE_VERSION}-linux-x64/{name}")
                member.size = len(data)
                archive.addfile(member, io.BytesIO(data))
        pins = {("linux", "x86_64"): ("linux-x64", hashlib.sha256(stream.getvalue()).hexdigest())}
        with tempfile.TemporaryDirectory() as folder, patch.dict(renderer.NODE_ARCHIVES, pins), \
                patch("urllib.request.urlopen", side_effect=lambda url, timeout: io.BytesIO(stream.getvalue())):
            root = Path(folder)
            renderer.stage_node(("linux", "x86_64"), root, root / "node")
            self.assertEqual(sorted(path.name for path in (root / "node").iterdir()), ["LICENSE", "node"])
            self.assertEqual((root / "node/node").read_bytes(), b"interpreter")
            if os.name != "nt":
                self.assertTrue((root / "node/node").stat().st_mode & 0o111)

    def test_every_installer_target_has_a_pinned_browser(self):
        self.assertEqual(set(renderer.MACOS_BROWSERS), {"aarch64", "x86_64"})
        names = {}
        for machine, suffix in [("x86_64", "_amd64.deb"), ("aarch64", "_arm64.deb")]:
            pins = renderer.linux_pins(machine)
            for name, url, digest in pins:
                self.assertTrue(name.endswith(suffix), name)
                self.assertTrue(url.startswith("https://snapshot.debian.org/archive/debian"), url)
                self.assertRegex(digest, "^[a-f0-9]{64}$")
            names[machine] = {name.split("_")[0] for name, _, _ in pins}
            self.assertIn("chromium-headless-shell", names[machine])
            # It needs a newer C library than Ubuntu 22.04 has; the system's own is used.
            self.assertNotIn("libexpat1", names[machine])
        self.assertEqual(names["x86_64"], names["aarch64"])

    def test_libraries_are_taken_by_the_name_a_program_loads(self):
        for name in ["libnss3.so", "libFLAC.so.12", "libpulsecommon-16.1.so"]:
            self.assertTrue(LIBRARY.fullmatch(name), name)
        for name in ["libdav1d.so.6.6.0", "libnss3.chk", "pulse.so"]:
            self.assertFalse(LIBRARY.fullmatch(name), name)


if __name__ == "__main__":
    unittest.main()
