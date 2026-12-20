import hashlib
import importlib.util
import json
import os
import tempfile
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    "builder", Path(__file__).with_name("build_runtime.py")
)
builder = importlib.util.module_from_spec(spec)
spec.loader.exec_module(builder)


class RuntimeBuilderTests(unittest.TestCase):
    def test_inventory_paths_reject_every_windows_dos_device_alias(self):
        for device in ["CON", "PRN", "AUX", "NUL", "COM1", "LPT9", "CONIN$", "CONOUT$", *[f"{prefix}{digit}" for prefix in ["COM", "LPT"]
                                                for digit in "¹²³"]]:
            for name in [device, device.lower() + ".txt", "bin/" + device + ".json",
                         device + " .txt", "bin/" + device + "   .data"]:
                with self.subTest(name=name), self.assertRaises(builder.BuildError):
                    builder.relative(name)
        for name in [" CON.txt", "bin/ NUL.data", " bin/tool", "bin/ ordinary.txt"]:
            with self.subTest(name=name), self.assertRaises(builder.BuildError):
                builder.relative(name)
        for name in ["bin/COM10.dll", "COMPOSITE.json", "company/normal", "bin/normal name.txt"]:
            self.assertEqual(builder.relative(name), name)

    def test_qwen_pack_binds_exact_binary_and_keeps_license_in_signed_inventory(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source"
            source.mkdir()
            binary = b"synthetic runtime"
            (source / "llama-server").write_bytes(binary)
            (source / "LICENSE").write_text("synthetic license")
            payload = root / "payload"
            site = payload / "python/lib/python3.12/site-packages"
            package = site / "frameleaf_ml"
            package.mkdir(parents=True)
            (package / "native_qwen.py").write_text("# synthetic")
            notices = payload / "licenses"
            notices.mkdir()
            digest = hashlib.sha256(binary).hexdigest()
            for name in ("llama-server", "LICENSE"):
                with self.subTest(missing=name):
                    missing = source / name
                    temporary_name = missing.rename(source / "omitted")
                    with self.assertRaisesRegex(builder.BuildError, "runtime_qwen_input_invalid"):
                        builder.stage_qwen_binary(source, digest, site, notices, "macos")
                    temporary_name.rename(missing)
            staged = builder.stage_qwen_binary(source, digest, site, notices, "macos")
            inventory = builder.inventory(payload)
            self.assertEqual(inventory[staged.relative_to(payload).as_posix()]["sha256"], digest)
            self.assertIn("licenses/llama.cpp-LICENSE.txt", inventory)
            staged.unlink()
            staged.parent.rmdir()
            with self.assertRaisesRegex(builder.BuildError, "digest_mismatch"):
                builder.stage_qwen_binary(source, "0" * 64, site, notices, "macos")

    FFMPEG_NOTICES = {
        "media-tools/FFMPEG-LICENSE.txt",
        "media-tools/FFMPEG-GPL-3.0.txt",
        "media-tools/FFMPEG-SOURCE.txt",
    }

    def ffmpeg_component(self, root, executable="ffmpeg"):
        media = root / "component/media"
        media.mkdir(parents=True)
        files = {}
        for name in (executable, "ffprobe", builder.FFMPEG_LICENSE):
            (media / name).write_text("synthetic " + name)
            files[name] = {"sha256": builder.sha256(media / name), "bytes": 1}
        builder.write_ffmpeg_notices(media, "8.1.3-1", "a" * 64)
        for name in (builder.FFMPEG_GPL, builder.FFMPEG_SOURCE):
            files[name] = {"sha256": builder.sha256(media / name), "bytes": 1}
        report = {
            "qualification": "passed",
            "version": "8.1.3-1",
            "archive": {"checksum": "sha256:" + "a" * 64},
            "sourceLockfileSha256": "b" * 64,
            "entryPoints": {"ffmpeg": executable, "ffprobe": "ffprobe"},
            "files": files,
        }
        (root / "component/qualification.json").write_text(json.dumps(report))
        return root / "component", report

    def test_pack_ffmpeg_is_the_qualified_file_with_its_licence_in_the_signed_inventory(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            component, report = self.ffmpeg_component(root)
            payload = root / "payload"
            payload.mkdir()
            receipt = builder.stage_ffmpeg(component, payload, "macos")
            inventory = builder.inventory(payload)
            self.assertEqual(
                set(inventory),
                {"media-tools/ffmpeg", *self.FFMPEG_NOTICES},
            )
            self.assertEqual(
                inventory["media-tools/FFMPEG-GPL-3.0.txt"]["sha256"], builder.FFMPEG_GPL_SHA256
            )
            pointer = (payload / "media-tools/FFMPEG-SOURCE.txt").read_text()
            self.assertIn("jellyfin-ffmpeg/tree/" + builder.FFMPEG_SOURCE_COMMITS["8.1.3-1"], pointer)
            self.assertIn("a" * 64, pointer)
            self.assertEqual(inventory["media-tools/ffmpeg"]["sha256"], report["files"]["ffmpeg"]["sha256"])
            if os.name != "nt":  # Windows has no execute bit
                self.assertTrue((payload / "media-tools/ffmpeg").stat().st_mode & 0o100)
            self.assertEqual(receipt["archiveSha256"], "a" * 64)
            self.assertEqual(receipt["version"], "8.1.3-1")

    def test_pack_reads_a_nested_entry_point_and_stages_it_where_the_runtime_looks(self):
        for system, executable in (("macos", "ffmpeg"), ("windows", "ffmpeg.exe")):
            with self.subTest(system=system), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                component, report = self.ffmpeg_component(root, executable)
                nested = component / "media/portable/bin" / executable
                nested.parent.mkdir(parents=True)
                (component / "media" / executable).rename(nested)
                entry = f"portable/bin/{executable}"
                report["files"][entry] = report["files"].pop(executable)
                report["entryPoints"]["ffmpeg"] = entry
                (component / "qualification.json").write_text(json.dumps(report))
                payload = root / "payload"
                payload.mkdir()
                receipt = builder.stage_ffmpeg(component, payload, system)
                self.assertEqual(receipt["entryPoint"], f"media-tools/{executable}")
                inventory = builder.inventory(payload)
                self.assertEqual(
                    set(inventory),
                    {f"media-tools/{executable}", *self.FFMPEG_NOTICES},
                )
                self.assertEqual(
                    inventory[f"media-tools/{executable}"]["sha256"],
                    report["files"][entry]["sha256"],
                )

    def test_pack_refuses_a_nested_entry_point_that_changed_escapes_or_is_another_program(self):
        for fault in ("changed", "escape", "other-name", "linked-folder"):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                component, report = self.ffmpeg_component(root)
                nested = component / "media/bin/ffmpeg"
                nested.parent.mkdir()
                (component / "media/ffmpeg").rename(nested)
                entry = "bin/ffmpeg"
                report["files"][entry] = report["files"].pop("ffmpeg")
                if fault == "changed":
                    nested.write_text("another program")
                elif fault == "escape":
                    entry = "../ffmpeg"
                    report["files"][entry] = report["files"]["bin/ffmpeg"]
                elif fault == "other-name":
                    nested.rename(nested.with_name("ffprobe"))
                    entry = "bin/ffprobe"
                    report["files"][entry] = report["files"]["bin/ffmpeg"]
                else:
                    moved = component / "media/elsewhere"
                    nested.parent.rename(moved)
                    nested.parent.symlink_to(moved)
                report["entryPoints"]["ffmpeg"] = entry
                (component / "qualification.json").write_text(json.dumps(report))
                payload = root / "payload"
                payload.mkdir()
                with self.assertRaisesRegex(builder.BuildError, "runtime_(ffmpeg|link|path)"):
                    builder.stage_ffmpeg(component, payload, "macos")

    def test_windows_pack_takes_the_exe(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            component, _ = self.ffmpeg_component(root, "ffmpeg.exe")
            payload = root / "payload"
            payload.mkdir()
            builder.stage_ffmpeg(component, payload, "windows")
            self.assertTrue((payload / "media-tools/ffmpeg.exe").is_file())

    def test_pack_refuses_ffmpeg_that_failed_changed_or_is_a_link(self):
        for fault in ("failed", "changed", "link", "no-licence", "other-entry"):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                component, report = self.ffmpeg_component(root)
                binary = component / "media/ffmpeg"
                if fault == "failed":
                    report["qualification"] = "failed"
                elif fault == "changed":
                    binary.write_text("another program")
                elif fault == "link":
                    binary.unlink()
                    binary.symlink_to(component / "media/ffprobe")
                elif fault == "no-licence":
                    del report["files"][builder.FFMPEG_LICENSE]
                else:
                    report["entryPoints"]["ffmpeg"] = "bin/ffmpeg"
                (component / "qualification.json").write_text(json.dumps(report))
                payload = root / "payload"
                payload.mkdir()
                with self.assertRaisesRegex(builder.BuildError, "runtime_(ffmpeg|link)"):
                    builder.stage_ffmpeg(component, payload, "macos")

    def test_pack_refuses_ffmpeg_without_its_exact_gpl_and_source_pointer(self):
        for fault in ("no-gpl", "other-gpl", "no-pointer", "other-pointer", "unpinned-version"):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                component, report = self.ffmpeg_component(root)
                name = builder.FFMPEG_GPL if "gpl" in fault else builder.FFMPEG_SOURCE
                if fault.startswith("no-"):
                    del report["files"][name]
                elif fault.startswith("other-"):
                    (component / "media" / name).write_bytes(b"something else")
                    report["files"][name]["sha256"] = builder.sha256(component / "media" / name)
                else:
                    report["version"] = "9.0.0-1"
                (component / "qualification.json").write_text(json.dumps(report))
                payload = root / "payload"
                payload.mkdir()
                with self.assertRaisesRegex(builder.BuildError, "runtime_ffmpeg"):
                    builder.stage_ffmpeg(component, payload, "macos")

    def test_only_the_packs_an_installer_carries_hold_ffmpeg(self):
        profiles = json.loads(
            (Path(__file__).parent.parent / "runtime/profiles.json").read_text()
        )["profiles"]
        self.assertLessEqual(builder.FFMPEG_PROFILES, set(profiles))
        self.assertEqual(builder.FFMPEG_PROFILES, {"cpu-ort", "coreml-ort"})

    def test_windows_qwen_pack_requires_the_owned_loopback_module(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            package = root / "site/frameleaf_ml"
            package.mkdir(parents=True)
            (package / "native_qwen.py").touch()
            (root / "llama-server.exe").write_bytes(b"fixture")
            (root / "LICENSE").write_text("fixture")
            digest = hashlib.sha256(b"fixture").hexdigest()
            with self.assertRaisesRegex(builder.BuildError, "runtime_qwen_input_invalid"):
                builder.stage_qwen_binary(root, digest, package.parent, root, "windows")
            (package / "native_qwen_windows.py").touch()
            installed = builder.stage_qwen_binary(root, digest, package.parent, root, "windows")
            self.assertEqual(installed.name, "llama-server.exe")

    def test_source_build_exception_is_only_used_by_the_locked_legacy_dependency(self):
        setuptools = "setuptools==80.9.0 --hash=sha256:" + "a" * 64 + "\n"
        antlr = "antlr4-python3-runtime==4.9.3 --hash=sha256:" + "b" * 64 + "\n"
        self.assertEqual(builder.source_build_requirements(setuptools), "")
        self.assertEqual(
            builder.source_build_requirements(antlr + setuptools), setuptools
        )
        # Pruning can drop setuptools from the install set; the pin then comes from the full lock.
        self.assertEqual(
            builder.source_build_requirements(antlr, antlr + setuptools), setuptools
        )
        for invalid in [antlr, antlr.replace("4.9.3", "4.9.4") + setuptools]:
            with self.assertRaises(builder.BuildError):
                builder.source_build_requirements(invalid)

    def test_source_package_is_exact_complete_and_never_ambiguous(self):
        def files(namespace):
            return [
                f"machine-learning/{namespace}/{name}"
                for name in [
                    "__init__.py",
                    "native_runtime.py",
                    "native_qualification.py",
                ]
            ]

        self.assertEqual(builder.source_package(files("frameleaf_ml")), "frameleaf_ml")
        for invalid in [
            [],
            files("foreign"),
            files("other_ml"),
            files("frameleaf_ml")[:-1],
            files("frameleaf_ml") + files("other_ml"),
        ]:
            with self.assertRaises(builder.BuildError):
                builder.source_package(invalid)

    def test_manifest_binds_only_supported_module_namespaces(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "python").write_bytes(b"fixture")
            default_result = builder.manifest(
                root,
                "python",
                "a" * 40,
                7,
                "macos",
                "aarch64",
                "CPUExecutionProvider",
            )
            self.assertEqual(default_result["moduleNamespace"], "frameleaf_ml")
            explicit_result = builder.manifest(
                root,
                "python",
                "a" * 40,
                7,
                "macos",
                "aarch64",
                "CPUExecutionProvider",
                "frameleaf_ml",
            )
            self.assertEqual(explicit_result["moduleNamespace"], "frameleaf_ml")
            for invalid in ["foreign", "other_ml"]:
                with self.assertRaises(builder.BuildError):
                    builder.manifest(
                        root,
                        "python",
                        "a" * 40,
                        7,
                        "macos",
                        "aarch64",
                        "CPUExecutionProvider",
                        invalid,
                    )

    def metal_root(self, temporary):
        root = Path(temporary)
        (root / "python").write_bytes(b"fixture")
        package = root / builder.METAL_PACKAGE
        package.mkdir(parents=True)
        for name in builder.METAL_FILES:
            (package / name).write_bytes(b"fixture")
        return root

    def test_coreml_manifest_is_limited_to_apple_silicon_macos(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = self.metal_root(temporary)
            arguments = (root, "python", "a" * 40, 7)
            value = builder.manifest(
                *arguments,
                "macos",
                "aarch64",
                "CoreMLExecutionProvider",
                "frameleaf_ml",
                metal_observer=True,
            )
            self.assertEqual(value["provider"], "CoreMLExecutionProvider")
            self.assertEqual(value["deviceObserver"], {"kind": "metal-v1"})
            # The processor manifest of the same pack seals the collector without naming it.
            processor = builder.manifest(
                *arguments,
                "macos",
                "aarch64",
                "CPUExecutionProvider",
                "frameleaf_ml",
                metal_observer=True,
            )
            self.assertNotIn("deviceObserver", processor)
            self.assertEqual(processor["files"], value["files"])
            for system, architecture, namespace, observer in [
                ("windows", "x86_64", "frameleaf_ml", True),
                ("linux", "aarch64", "frameleaf_ml", True),
                ("macos", "x86_64", "frameleaf_ml", True),
                # A CoreML runtime without its collector, or with an unapproved namespace, is never admitted.
                ("macos", "aarch64", "frameleaf_ml", False),
                ("macos", "aarch64", "other_ml", True),
            ]:
                with self.assertRaises(builder.BuildError):
                    builder.manifest(
                        *arguments,
                        system,
                        architecture,
                        "CoreMLExecutionProvider",
                        namespace,
                        metal_observer=observer,
                    )
            (root / builder.METAL_PACKAGE / "entry.py").unlink()
            with self.assertRaisesRegex(builder.BuildError, "device_observer"):
                builder.manifest(
                    *arguments,
                    "macos",
                    "aarch64",
                    "CoreMLExecutionProvider",
                    "frameleaf_ml",
                    metal_observer=True,
                )

    def test_cuda_and_openvino_manifests_are_limited_to_their_approved_targets(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "python").write_bytes(b"fixture")
            arguments = (root, "python", "a" * 40, 7)
            for provider, systems in [
                ("CUDAExecutionProvider", ["windows", "linux"]),
                ("OpenVINOExecutionProvider", ["windows", "linux"]),
            ]:
                for system in systems:
                    value = builder.manifest(
                        *arguments, system, "x86_64", provider, "frameleaf_ml"
                    )
                    self.assertEqual(value["provider"], provider)
                    # Only CoreML has a device collector.
                    self.assertNotIn("deviceObserver", value)
                for system, architecture in [
                    ("macos", "aarch64"),
                    ("macos", "x86_64"),
                    ("linux", "aarch64"),
                ]:
                    with self.assertRaises(builder.BuildError):
                        builder.manifest(*arguments, system, architecture, provider)
                with self.assertRaises(builder.BuildError):
                    builder.manifest(
                        *arguments,
                        "linux",
                        "x86_64",
                        provider,
                        "frameleaf_ml",
                        metal_observer=True,
                    )
            for provider, approved in [
                ("MIGraphXExecutionProvider", [("linux", "x86_64")]),
                ("ProGpuCuda", [("windows", "x86_64"), ("linux", "x86_64")]),
                ("ProGpuMps", [("macos", "aarch64")]),
            ]:
                for system, architecture in approved:
                    value = builder.manifest(
                        *arguments, system, architecture, provider, "frameleaf_ml"
                    )
                    self.assertEqual(value["provider"], provider)
                for system, architecture in [
                    ("macos", "aarch64"),
                    ("macos", "x86_64"),
                    ("windows", "x86_64"),
                    ("linux", "x86_64"),
                    ("linux", "aarch64"),
                ]:
                    if (system, architecture) not in approved:
                        with self.assertRaises(builder.BuildError):
                            builder.manifest(*arguments, system, architecture, provider)
            # A provider nobody approved has no recipe.
            with self.assertRaises(builder.BuildError):
                builder.manifest(
                    *arguments, "linux", "x86_64", "TensorrtExecutionProvider"
                )

    def test_only_the_gpu_wheel_comes_from_the_cuda_feed(self):
        def block(name):
            return (
                f"{name}==1.0 \\\n"
                f"    --hash=sha256:{'a' * 64} \\\n"
                f"    --hash=sha256:{'b' * 64}\n"
            )

        locked = block("numpy") + block("onnxruntime-gpu") + block("nvidia-cudnn-cu12")
        # The feed also mirrors other packages at other versions, so nothing else may be
        # resolved against it.
        rest, feed, index = builder.feed_requirements("CUDAExecutionProvider", locked)
        self.assertEqual(feed, block("onnxruntime-gpu"))
        self.assertEqual(rest, block("numpy") + block("nvidia-cudnn-cu12"))
        self.assertEqual(index, builder.CUDA_FEED)
        for provider in ["CPUExecutionProvider", "OpenVINOExecutionProvider"]:
            self.assertEqual(
                builder.feed_requirements(provider, locked), (locked, "", None)
            )
        with self.assertRaises(builder.BuildError):
            builder.feed_requirements("CUDAExecutionProvider", block("numpy"))

    def test_collector_is_staged_only_with_the_hashes_its_build_recorded(self):
        import hashlib
        import json

        fields = (
            "packageInitSha256",
            "entrySha256",
            "loaderSha256",
            "adapterSha256",
            "librarySha256",
        )
        with tempfile.TemporaryDirectory() as temporary:
            component = Path(temporary) / "component"
            component.mkdir()
            provenance = {}
            for name, field in zip(builder.METAL_FILES, fields):
                (component / name).write_bytes(name.encode())
                provenance[field] = hashlib.sha256(name.encode()).hexdigest()
            (component / "provenance.json").write_text(json.dumps(provenance))
            payload = Path(temporary) / "payload"
            payload.mkdir()
            builder.stage_metal_observer(payload, component)
            self.assertEqual(
                sorted(path.name for path in (payload / builder.METAL_PACKAGE).iterdir()),
                sorted(builder.METAL_FILES),
            )
            (component / "entry.py").write_bytes(b"changed after its build")
            other = Path(temporary) / "other"
            other.mkdir()
            with self.assertRaisesRegex(builder.BuildError, "hash_invalid"):
                builder.stage_metal_observer(other, component)
            (component / "extra.py").write_bytes(b"unapproved")
            with self.assertRaisesRegex(builder.BuildError, "inventory_invalid"):
                builder.stage_metal_observer(Path(temporary), component)

    def test_inventory_is_stable_and_binds_every_byte(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "python").write_bytes(b"fixture")
            first = builder.inventory(root)
            self.assertEqual(first, builder.inventory(root))
            self.assertEqual(first["python"]["bytes"], 7)
            (root / "python").write_bytes(b"changed")
            self.assertNotEqual(first, builder.inventory(root))

    def test_flattened_links_cannot_escape_the_downloaded_python(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source"
            source.mkdir()
            (source / "binary").write_bytes(b"python")
            try:
                (source / "alias").symlink_to("binary")
            except OSError:
                self.skipTest("symlink creation unavailable")
            builder.copy_python(source, root / "copy")
            self.assertFalse((root / "copy" / "alias").is_symlink())
            self.assertEqual((root / "copy" / "alias").read_bytes(), b"python")
            (source / "alias").unlink()
            (root / "private").write_bytes(b"do not copy")
            (source / "alias").symlink_to(root / "private")
            with self.assertRaises(builder.BuildError):
                builder.copy_python(source, root / "bad")

    def test_manifest_matches_supervisor_contract_and_rejects_unsupported_platform(
        self,
    ):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "python").write_bytes(b"fixture")
            value = builder.manifest(
                root, "python", "a" * 40, 7, "macos", "aarch64", "CPUExecutionProvider"
            )
            self.assertEqual(value["schemaVersion"], 1)
            self.assertEqual(value["sourceRevision"], "a" * 40)
            self.assertEqual(value["files"], builder.inventory(root))
            with self.assertRaises(builder.BuildError):
                builder.manifest(
                    root,
                    "../python",
                    "a" * 40,
                    7,
                    "macos",
                    "aarch64",
                    "CPUExecutionProvider",
                )

    def test_python_download_alias_does_not_count_as_another_installation(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            actual = root / "cpython-3.12.13-macos-aarch64-none"
            actual.mkdir()
            try:
                (root / "cpython-3.12-macos-aarch64-none").symlink_to(
                    actual, target_is_directory=True
                )
            except OSError:
                self.skipTest("directory symlink unavailable")
            self.assertEqual(builder.downloaded_python(root), actual)
            (root / "cpython-other").mkdir()
            with self.assertRaises(builder.BuildError):
                builder.downloaded_python(root)

    def test_build_tools_keep_the_exact_exported_hashes(self):
        value = (
            "setuptools==80.9.0 \\\n    --hash=sha256:"
            + "a" * 64
            + "\n# note\nother==1\n"
        )
        self.assertEqual(
            builder.requirement_block(value, "setuptools"), value.split("# note")[0]
        )
        with self.assertRaises(builder.BuildError):
            builder.requirement_block("setuptools>=1\n", "setuptools")

    def test_intel_macos_takes_the_last_onnxruntime_with_a_wheel_for_it(self):
        # FD-6: the locked onnxruntime publishes no Intel macOS wheel, so that one target
        # installs one exact, hash-pinned wheel instead; every other target keeps the lock.
        import json

        profiles = json.loads(
            (Path(__file__).parent.parent / "runtime/profiles.json").read_text()
        )["profiles"]
        cpu = profiles["cpu-ort"]
        self.assertIn("macos-x86_64", cpu["targets"])
        pins = builder.target_pins(cpu, "macos-x86_64")
        self.assertEqual(set(pins), {"onnxruntime"})
        for name, profile in profiles.items():
            for target in profile["targets"]:
                if (name, target) != ("cpu-ort", "macos-x86_64"):
                    self.assertEqual(builder.target_pins(profile, target), {})
        locked = (
            "numpy==2.5.4 \\\n    --hash=sha256:" + "a" * 64 + "\n"
            "onnxruntime==1.31.0 \\\n    --hash=sha256:" + "b" * 64 + " \\\n"
            "    --hash=sha256:" + "c" * 64 + "\n"
            "packaging==26.3 \\\n    --hash=sha256:" + "d" * 64 + "\n"
        )
        self.assertEqual(builder.pinned_requirements(locked, {}), locked)
        pinned = builder.pinned_requirements(locked, pins)
        self.assertEqual(
            pinned,
            "numpy==2.5.4 \\\n    --hash=sha256:" + "a" * 64 + "\n"
            f"onnxruntime=={pins['onnxruntime']['version']} \\\n"
            f"    --hash=sha256:{pins['onnxruntime']['sha256']}\n"
            "packaging==26.3 \\\n    --hash=sha256:" + "d" * 64 + "\n",
        )
        builder.validate_requirements(pinned)
        # A pin replaces a locked package; it cannot add one the source does not use.
        with self.assertRaises(builder.BuildError):
            builder.pinned_requirements(locked.replace("onnxruntime", "other"), pins)

    def test_a_target_pin_is_one_exact_version_and_one_wheel_hash(self):
        good = {"version": "1.23.2", "sha256": "a" * 64}
        for pin in [
            {"version": ">=1.23", "sha256": "a" * 64},
            {"version": "1.23.2", "sha256": "a" * 63},
            {"version": "1.23.2"},
            {**good, "url": "https://example.com/onnxruntime.whl"},
            "1.23.2",
        ]:
            with self.assertRaises(builder.BuildError):
                builder.target_pins(
                    {"targetPins": {"macos-x86_64": {"onnxruntime": pin}}},
                    "macos-x86_64",
                )
        with self.assertRaises(builder.BuildError):
            builder.target_pins(
                {"targetPins": {"macos-x86_64": {"onnxruntime -r x": good}}},
                "macos-x86_64",
            )

    def test_git_source_bytes_are_canonical_despite_checkout_line_endings(self):
        import shutil

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            git = shutil.which("git")
            env = builder.build_environment(root, {})
            for arguments in (["init"], ["config", "core.autocrlf", "true"]):
                builder.run([git, *arguments], cwd=root, env=env)
            (root / "module.py").write_bytes(b"value = 1\n")
            builder.run([git, "add", "module.py"], cwd=root, env=env)
            builder.run(
                [
                    git,
                    "-c",
                    "user.name=Fixture",
                    "-c",
                    "user.email=fixture@example.invalid",
                    "commit",
                    "-m",
                    "fixture",
                ],
                cwd=root,
                env=env,
            )
            revision = builder.run([git, "rev-parse", "HEAD"], cwd=root, env=env)
            (root / "module.py").write_bytes(b"value = 1\r\n")
            self.assertEqual(
                builder.git_blob(git, root, revision, "module.py", env), b"value = 1\n"
            )

    def test_build_environment_does_not_inherit_cloud_or_python_authority(self):
        with tempfile.TemporaryDirectory() as temporary:
            environment = builder.build_environment(
                Path(temporary),
                {
                    "PATH": "/bin",
                    "HOME": "private",
                    "AWS_SECRET_ACCESS_KEY": "secret",
                    "PYTHONPATH": "external",
                    "UV_INDEX_URL": "https://other.invalid",
                },
            )
            self.assertNotIn("AWS_SECRET_ACCESS_KEY", environment)
            self.assertNotIn("PYTHONPATH", environment)
            self.assertNotIn("UV_INDEX_URL", environment)
            self.assertNotEqual(environment["HOME"], "private")


class RuntimeFailureReceiptTests(unittest.TestCase):
    def test_inventory_reports_the_exact_case_collision(self):
        from types import SimpleNamespace
        from unittest.mock import patch
        import stat

        root = Path("fixture")
        with (
            patch.object(
                Path, "rglob", return_value=[root / "Python.h", root / "python.h"]
            ),
            patch.object(
                builder,
                "regular",
                return_value=SimpleNamespace(st_mode=stat.S_IFREG, st_size=1),
            ),
            patch.object(builder, "sha256", return_value="a" * 64),
        ):
            with self.assertRaisesRegex(
                builder.BuildError, "runtime_case_collision.*python.h"
            ):
                builder.inventory(root)

    def test_private_headless_python_omits_terminal_database_but_keeps_licences(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source"
            (source / "share" / "terminfo" / "E").mkdir(parents=True)
            (source / "share" / "terminfo" / "E" / "Eterm").write_bytes(b"terminal")
            (source / "share" / "doc").mkdir()
            (source / "share" / "doc" / "LICENSE").write_bytes(b"licence")
            (source / "python").write_bytes(b"interpreter")
            builder.copy_python(source, root / "copy")
            self.assertFalse((root / "copy" / "share" / "terminfo").exists())
            self.assertEqual(
                (root / "copy" / "share" / "doc" / "LICENSE").read_bytes(), b"licence"
            )
            self.assertEqual((root / "copy" / "python").read_bytes(), b"interpreter")

    def test_dependency_sources_match_the_locked_platform_markers(self):
        for architecture in ["x86_64", "aarch64"]:
            self.assertIn(
                "https://download.pytorch.org/whl/cpu",
                builder.dependency_indexes("linux", architecture),
            )
        for system, architecture in [
            ("windows", "x86_64"),
            ("macos", "aarch64"),
        ]:
            self.assertEqual(
                builder.dependency_indexes(system, architecture),
                ["--default-index", "https://pypi.org/simple"],
            )
        self.assertTrue(
            builder.CUDA_FEED.startswith(
                "https://aiinfra.pkgs.visualstudio.com/PublicPackages/_packaging/onnxruntime-cuda-12/"
            )
        )

    def test_windows_system_root_survives_uppercase_environment_keys(self):
        import os
        from types import SimpleNamespace
        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            system = str(root / "Windows")
            with patch.object(
                builder, "os", SimpleNamespace(name="nt", defpath=os.defpath)
            ):
                for key in ("SYSTEMROOT", "SystemRoot"):
                    environment = builder.build_environment(
                        root, {key: system, "AWS_SECRET_ACCESS_KEY": "secret"}
                    )
                    self.assertEqual(environment["SystemRoot"], system)
                    self.assertEqual(
                        environment["PATH"], str(Path(system) / "System32")
                    )
                    self.assertNotIn("AWS_SECRET_ACCESS_KEY", environment)


if __name__ == "__main__":
    unittest.main()
