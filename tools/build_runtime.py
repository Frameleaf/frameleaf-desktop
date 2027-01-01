"""Construct an unsigned, pinned private ML runtime; release signing is a separate authority."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from urllib.parse import urlsplit


# The server admits a CoreML report only from a runtime whose signed manifest carries this
# collector (server `desktop-runtime-attestation.ts`); its library hash is the collector identity.
METAL_PACKAGE = "private/frameleaf_desktop_ml"
METAL_FILES = (
    "__init__.py",
    "entry.py",
    "metal_observer.py",
    "metal_inference.py",
    "_frameleaf_coreml_observer.dylib",
)
CPU_PROVIDER = "CPUExecutionProvider"
# An accelerated pack keeps the processor manifest as `manifest.json` and adds this one over the
# same payload, so the app can fall back to the processor without a second copy in the installer.
ACCELERATED_MANIFEST = "manifest-accelerated.json"
# FD-56: where each accelerated provider may be built, as the server's runtime-profiles.json
# approves it.
ACCELERATED_TARGETS = {
    "CoreMLExecutionProvider": {("macos", "aarch64")},
    "CUDAExecutionProvider": {("windows", "x86_64"), ("linux", "x86_64")},
    "OpenVINOExecutionProvider": {("windows", "x86_64"), ("linux", "x86_64")},
    "MIGraphXExecutionProvider": {("linux", "x86_64")},
    "ProGpuCuda": {("windows", "x86_64"), ("linux", "x86_64")},
    "ProGpuMps": {("macos", "aarch64")},
}
# The server's lock takes onnxruntime-gpu from this explicit index (`onnxruntime-cuda12` in its
# pyproject.toml): the CUDA 12 build, which PyPI no longer carries. Only that one package is
# installed from it (the feed also mirrors other packages at other versions), and like every
# wheel it is checked against the hash the lock records.
CUDA_FEED = "https://aiinfra.pkgs.visualstudio.com/PublicPackages/_packaging/onnxruntime-cuda-12/pypi/simple/"
# The CUDA, cuDNN and (on Windows) OpenVINO libraries a pack carries are those the runtime source's
# `desktop-cuda` and `desktop-openvino` extras lock: the versions each provider library was built
# against. A container has them in its image; a desktop has no installation of them.
# Packages taken from an index of their own, as the server's lock does.
FEED_PACKAGES = {
    "CUDAExecutionProvider": ("onnxruntime-gpu", CUDA_FEED),
    "ProGpuCuda": ("onnxruntime-gpu", CUDA_FEED),
}



class BuildError(RuntimeError):
    pass


# Server-only features (image description via torch/transformers) and the GUI OpenCV that
# rapidocr drags in beside headless; keep faster-whisper so speech workloads run cleanly.
DESKTOP_UNUSED = ("torch", "torchvision", "transformers", "opencv-python")


def sha256(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def relative(value: str) -> str:
    if not value or len(value) > 4096 or "\\" in value or ":" in value:
        raise BuildError("runtime_path_invalid")
    for part in value.split("/"):
        stem = part.split(".")[0].rstrip(" ").upper()
        if (
            part in {"", ".", ".."}
            or part.startswith(" ")
            or part.endswith((".", " "))
            or any(ord(char) < 32 or ord(char) == 127 for char in part)
            or stem in {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"}
            or re.fullmatch(r"(?:COM|LPT)[1-9¹²³]", stem)
        ):
            raise BuildError("runtime_path_invalid")
    return value


def regular(path: Path) -> os.stat_result:
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
        raise BuildError("runtime_link_forbidden")
    return info


def inventory(root: Path) -> dict[str, dict[str, str | int]]:
    files = {}
    folded = set()
    total = 0
    for count, path in enumerate(sorted(root.rglob("*")), 1):
        if count > 100_000:
            raise BuildError("runtime_inventory_limit")
        info = regular(path)
        if stat.S_ISDIR(info.st_mode):
            continue
        if not stat.S_ISREG(info.st_mode):
            raise BuildError("runtime_special_file_forbidden")
        name = relative(path.relative_to(root).as_posix())
        total += info.st_size
        if name.lower() in folded:
            raise BuildError(f"runtime_case_collision:{name[:256]}")
        if info.st_size > 16 * 1024**3 or total > 64 * 1024**3:
            raise BuildError("runtime_inventory_size_invalid")
        folded.add(name.lower())
        files[name] = {"sha256": sha256(path), "bytes": info.st_size}
    if not files:
        raise BuildError("runtime_inventory_empty")
    return files


def copy_python(source: Path, destination: Path) -> None:
    source = source.resolve(strict=True)
    # Standalone Python's aliases are internal; flatten them so the installer never adopts links.
    for path in source.rglob("*"):
        if path.is_symlink() and (
            not path.resolve(strict=True).is_relative_to(source)
            or not path.resolve().is_file()
        ):
            raise BuildError("runtime_python_link_escape")
    # Linux terminfo contains E/Eterm and e/eterm; this fixed-module headless runtime never uses it.
    shutil.copytree(
        source,
        destination,
        symlinks=False,
        ignore=lambda directory, _names: (
            {"terminfo"} if Path(directory) == source / "share" else set()
        ),
    )


def downloaded_python(root: Path) -> Path:
    prefixes = [
        path
        for path in root.iterdir()
        if path.name.startswith("cpython-")
        and path.is_dir()
        and not path.is_symlink()
        and not getattr(path.lstat(), "st_file_attributes", 0) & 0x400
    ]
    if len(prefixes) != 1:
        raise BuildError("runtime_python_inventory_invalid")
    return prefixes[0]


def source_package(tracked: list[str]) -> str:
    namespaces = {
        name.split("/")[1] for name in tracked if name.startswith("machine-learning/")
    }
    if namespaces != {"frameleaf_ml"}:
        raise BuildError("runtime_source_package_invalid")
    namespace = "frameleaf_ml"
    required = {
        f"machine-learning/{namespace}/{name}"
        for name in ["__init__.py", "native_runtime.py", "native_qualification.py"]
    }
    if not required <= set(tracked):
        raise BuildError("runtime_source_package_invalid")
    return namespace


def manifest(
    root: Path,
    python: str,
    revision: str,
    epoch: int,
    system: str,
    architecture: str,
    provider: str,
    module_namespace: str = "frameleaf_ml",
    *,
    metal_observer: bool = False,
) -> dict:
    relative(python)
    if (
        not re.fullmatch(r"[a-f0-9]{40}", revision)
        or not 1 <= epoch < 2**63
        or module_namespace != "frameleaf_ml"
        or system not in {"macos", "windows", "linux"}
        or architecture not in {"aarch64", "x86_64"}
        or not (
            provider == CPU_PROVIDER
            or (system, architecture) in ACCELERATED_TARGETS.get(provider, set())
        )
        # Without its collector a CoreML runtime can never be admitted.
        or (provider == "CoreMLExecutionProvider" and not metal_observer)
        or (metal_observer and provider not in {CPU_PROVIDER, "CoreMLExecutionProvider"})
    ):
        raise BuildError("runtime_manifest_invalid")
    files = inventory(root)
    if python not in files:
        raise BuildError("runtime_interpreter_missing")
    if metal_observer and (
        system != "macos"
        or architecture != "aarch64"
        or any(
            f"{METAL_PACKAGE}/{name}" not in files
            or not 0 < files[f"{METAL_PACKAGE}/{name}"]["bytes"] <= 4 * 1024 * 1024
            for name in METAL_FILES
        )
    ):
        raise BuildError("runtime_device_observer_invalid")
    return {
        "schemaVersion": 1,
        "protocolVersion": 1,
        "epoch": epoch,
        "platform": system,
        "architecture": architecture,
        "provider": provider,
        "python": python,
        "sourceRevision": revision,
        "moduleNamespace": module_namespace,
        **(
            {"deviceObserver": {"kind": "metal-v1"}}
            if metal_observer and provider == "CoreMLExecutionProvider"
            else {}
        ),
        "files": files,
    }


def stage_metal_observer(payload: Path, component: Path) -> None:
    files = inventory(component)
    if set(files) != set(METAL_FILES) | {"provenance.json"}:
        raise BuildError("runtime_device_observer_inventory_invalid")
    provenance = json.loads((component / "provenance.json").read_text())
    fields = dict(
        zip(
            METAL_FILES,
            (
                "packageInitSha256",
                "entrySha256",
                "loaderSha256",
                "adapterSha256",
                "librarySha256",
            ),
            strict=True,
        )
    )
    if any(
        files[name]["sha256"] != provenance.get(field) for name, field in fields.items()
    ):
        raise BuildError("runtime_device_observer_hash_invalid")
    destination = payload / METAL_PACKAGE
    destination.mkdir(parents=True, exist_ok=False)
    for name in METAL_FILES:
        target = destination / name
        shutil.copyfile(component / name, target)
        if sha256(target) != provenance[fields[name]]:
            raise BuildError("runtime_device_observer_hash_invalid")


def build_environment(work: Path, inherited: dict[str, str]) -> dict[str, str]:
    home = work / "home"
    home.mkdir(exist_ok=True, mode=0o700)
    env = {
        "PATH": os.defpath,
        "HOME": str(home),
        "USERPROFILE": str(home),
        "UV_CACHE_DIR": str(work / "uv-cache"),
        "UV_COMPILE_BYTECODE": "0",
        "UV_PYTHON_DOWNLOADS": "manual",
        "PYTHONDONTWRITEBYTECODE": "1",
        "TMPDIR": str(work),
        "TMP": str(work),
        "TEMP": str(work),
        "HF_HOME": str(work / "huggingface"),
        "HF_HUB_DISABLE_TELEMETRY": "1",
    }
    # Python normalizes Windows environment keys to uppercase.
    system_root = next(
        (value for key, value in inherited.items() if key.upper() == "SYSTEMROOT"), None
    )
    if os.name == "nt" and system_root:
        env["SystemRoot"] = system_root
        env["PATH"] = str(Path(system_root) / "System32")
    return env


def run(arguments: list[str | Path], *, cwd: Path, env: dict[str, str]) -> str:
    result = subprocess.run(
        arguments, cwd=cwd, env=env, text=True, capture_output=True, timeout=1200
    )
    if result.returncode:
        # Only approved, credential-free sources run here; keep detailed tool diagnostics local.
        Path(
            env.get(
                "FRAMELEAF_BUILD_ERROR_LOG",
                str(Path(env["HOME"]).parent / "command-error.log"),
            )
        ).write_text(result.stderr[-32_768:])
        raise BuildError(
            f"runtime_build_command_failed:{Path(arguments[0]).name}:{result.returncode}"
        )
    return result.stdout.strip()


def git_blob(
    git: str, root: Path, revision: str, name: str, env: dict[str, str]
) -> bytes:
    relative(name)
    # "<mode> <type> <object>\t<path>": the plain listing, which every git prints (`--format`
    # needs git 2.36, newer than Ubuntu 22.04's).
    listing = run([git, "ls-tree", revision, "--", name], cwd=root, env=env)
    mode = listing.split(" ", 1)[0] if listing.count("\n") == 0 else ""
    if mode not in {"100644", "100755"}:
        raise BuildError("runtime_source_file_invalid")
    size = int(run([git, "cat-file", "-s", f"{revision}:{name}"], cwd=root, env=env))
    if size > 16 * 1024 * 1024:
        raise BuildError("runtime_source_file_too_large")
    result = subprocess.run(
        [git, "show", f"{revision}:{name}"],
        cwd=root,
        env=env,
        capture_output=True,
        timeout=30,
    )
    if result.returncode or len(result.stdout) != size:
        raise BuildError("runtime_source_file_invalid")
    return result.stdout


def validate_requirements(text: str) -> None:
    if "--hash=sha256:" not in text or "-e " in text or "file:" in text:
        raise BuildError("runtime_requirements_unpinned")
    for address in re.findall(r"https?://[^\s;\\]+", text):
        parsed = urlsplit(address)
        if (
            parsed.scheme != "https"
            or parsed.username
            or parsed.password
            or parsed.query
            or parsed.hostname
            not in {"pypi.org", "files.pythonhosted.org", "download.pytorch.org"}
        ):
            raise BuildError("runtime_dependency_source_unapproved")


def requirement_block(text: str, name: str) -> str:
    lines = text.splitlines()
    starts = [index for index, line in enumerate(lines) if line.startswith(name + "==")]
    if len(starts) != 1:
        raise BuildError("runtime_build_tool_not_pinned")
    index = starts[0]
    result = [lines[index]]
    while result[-1].rstrip().endswith("\\"):
        index += 1
        if index >= len(lines):
            raise BuildError("runtime_build_tool_not_pinned")
        result.append(lines[index])
    block = "\n".join(result) + "\n"
    if "--hash=sha256:" not in block:
        raise BuildError("runtime_build_tool_not_pinned")
    return block


def source_build_requirements(text: str, locked: str | None = None) -> str:
    if not re.search(r"^antlr4-python3-runtime==", text, re.MULTILINE):
        return ""
    if not requirement_block(text, "antlr4-python3-runtime").startswith(
        "antlr4-python3-runtime==4.9.3 "
    ):
        raise BuildError("runtime_source_build_not_approved")
    return requirement_block(text if locked is None else locked, "setuptools")


def feed_requirements(provider: str, text: str) -> tuple[str, str, str | None]:
    """Split the requirements into those installed from the usual indexes and the one package
    the server's lock takes from its own index: (the rest, that package's block, its index)."""
    if provider not in FEED_PACKAGES:
        return text, "", None
    name, index = FEED_PACKAGES[provider]
    block = requirement_block(text, name)
    if text.count(block) != 1:
        raise BuildError("runtime_build_tool_not_pinned")
    return text.replace(block, ""), block, index


def target_pins(profile: dict, target: str) -> dict[str, dict[str, str]]:
    """The packages a target takes at another exact version than the runtime source locks,
    because the locked version publishes no wheel for it (FD-6: onnxruntime on Intel macOS)."""
    pins = profile.get("targetPins", {}).get(target, {})
    if not isinstance(pins, dict) or any(
        not re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", name)
        or not isinstance(pin, dict)
        or set(pin) != {"version", "sha256"}
        or not re.fullmatch(r"[0-9]+(?:\.[0-9]+){1,3}", str(pin["version"]))
        or not re.fullmatch(r"[a-f0-9]{64}", str(pin["sha256"]))
        for name, pin in pins.items()
    ):
        raise BuildError("runtime_target_pin_invalid")
    return pins


def pinned_requirements(text: str, pins: dict[str, dict[str, str]]) -> str:
    """Replace each pinned package's locked requirement with the one wheel the pin names. The
    package must be locked exactly once: a pin never adds a package the source does not use."""
    for name, pin in sorted(pins.items()):
        block = requirement_block(text, name)
        if text.count(block) != 1:
            raise BuildError("runtime_build_tool_not_pinned")
        text = text.replace(
            block, f"{name}=={pin['version']} \\\n    --hash=sha256:{pin['sha256']}\n"
        )
    return text


def dependency_indexes(system: str, architecture: str, provider: str = "") -> list[str]:
    # Linux wheels use the dedicated PyTorch CPU or CUDA feed; keep Windows/macOS on PyPI.
    indexes = ["--default-index", "https://pypi.org/simple"]
    if system == "linux" and architecture in {"x86_64", "aarch64"}:
        wheel_index = (
            "https://download.pytorch.org/whl/cu126"
            if provider == "ProGpuCuda"
            else "https://download.pytorch.org/whl/cpu"
        )
        indexes += [
            "--index",
            wheel_index,
            "--index-strategy",
            "unsafe-best-match",
        ]
    return indexes


QWEN_LLAMA_REVISION = "7fe450e19305b828c199d602c23a8337aaa1f03b"
# FL-1760: the packs an installer carries also hold FFmpeg, for video conversions on computers
# without the host package. The packs delivered on demand sit beside one of these.
FFMPEG_PROFILES = frozenset({"cpu-ort", "coreml-ort"})
FFMPEG_FOLDER = "media-tools"
FFMPEG_LICENSE = "FFMPEG-LICENSE.txt"
FFMPEG_GPL = "FFMPEG-GPL-3.0.txt"
FFMPEG_SOURCE = "FFMPEG-SOURCE.txt"
# COPYING.GPLv3 of the source commit below, kept in this repository so no build downloads it.
FFMPEG_GPL_SHA256 = "8ceb4b9ee5adedde47b31e975c1d90c73ad27b6b165a1dcd80c7c545eb65b903"
# A new FFmpeg version stops the build until its exact source commit is recorded here.
FFMPEG_SOURCE_COMMITS = {"8.1.3-1": "253db2a7b0a8045c54ce68ce33d7f601229b1822"}


def stage_qwen_binary(source: Path, expected: str, site: Path, notices: Path, system: str) -> Path:
    executable = "llama-server.exe" if system == "windows" else "llama-server"
    binary, license_file = (source / name for name in (executable, "LICENSE"))
    try:
        source_info = regular(source)
        binary_info = regular(binary)
        license_info = regular(license_file)
    except (FileNotFoundError, NotADirectoryError) as error:
        raise BuildError("runtime_qwen_input_invalid") from error
    if (
        not stat.S_ISDIR(source_info.st_mode)
        or not re.fullmatch(r"[a-f0-9]{64}", expected)
        or not stat.S_ISREG(binary_info.st_mode)
        or not stat.S_ISREG(license_info.st_mode)
        or license_info.st_size not in range(1, 64 * 1024)
        or not (site / "frameleaf_ml/native_qwen.py").is_file()
        or (system == "windows" and not (site / "frameleaf_ml/native_qwen_windows.py").is_file())
    ):
        raise BuildError("runtime_qwen_input_invalid")
    destination = site / "frameleaf_ml/native-bin" / executable
    destination.parent.mkdir()
    shutil.copyfile(binary, destination)
    if sha256(destination) != expected:
        raise BuildError("runtime_qwen_binary_digest_mismatch")
    destination.chmod(0o755)
    for entry in sorted(source.iterdir()):
        if entry.name in {executable, "LICENSE"}:
            continue
        is_runtime_lib = (
            (system == "windows" and entry.name.lower().endswith(".dll"))
            or (system == "linux" and ".so" in entry.name)
        )
        if not is_runtime_lib:
            continue
        info = regular(entry)
        if not stat.S_ISREG(info.st_mode):
            raise BuildError("runtime_qwen_input_invalid")
        copied = destination.parent / entry.name
        shutil.copyfile(entry, copied)
        copied.chmod(0o755)
    shutil.copyfile(license_file, notices / "llama.cpp-LICENSE.txt")
    return destination


def qualified_ffmpeg(source: Path, revision: str, work: Path) -> Path:
    """The source's pinned FFmpeg, downloaded, verified and qualified as for the host package."""
    from build_host_ffmpeg import build as build_ffmpeg

    component = work / "ffmpeg-component"
    build_ffmpeg(source, revision, component)
    return component


def ffmpeg_source_notice(version: str, archive_sha256: str) -> bytes:
    commit = FFMPEG_SOURCE_COMMITS.get(version)
    if commit is None:
        raise BuildError("runtime_ffmpeg_source_unpinned")
    repository = "https://github.com/jellyfin/jellyfin-ffmpeg"
    return (
        f"This folder holds an unmodified build of Jellyfin FFmpeg {version}, licensed under the\n"
        f"GNU General Public License, version 3 or later. The full text is in {FFMPEG_GPL}.\n\n"
        f"FFmpeg source and build scripts: {repository}/tree/{commit}\n"
        "The build scripts at that commit name the source of each bundled library.\n"
        f"Upstream release: {repository}/releases/tag/v{version}\n"
        f"SHA-256 of the upstream archive this build came from: {archive_sha256}\n"
    ).encode()


def write_ffmpeg_notices(folder: Path, version: str, archive_sha256: str) -> None:
    text = (Path(__file__).parent.parent / "runtime/ffmpeg-GPL-3.0.txt").read_bytes()
    if hashlib.sha256(text).hexdigest() != FFMPEG_GPL_SHA256:
        raise BuildError("runtime_ffmpeg_licence_changed")
    (folder / FFMPEG_GPL).write_bytes(text)
    (folder / FFMPEG_SOURCE).write_bytes(ffmpeg_source_notice(version, archive_sha256))


def stage_ffmpeg(component: Path, payload: Path, system: str) -> dict:
    """Only the encoder and its licence notices, each still the file that was qualified."""
    executable = "ffmpeg.exe" if system == "windows" else "ffmpeg"
    try:
        report = json.loads((component / "qualification.json").read_text())
        files = report["files"]
        # Where the archive keeps it may be nested; where the runtime looks for it is fixed.
        entry = relative(report["entryPoints"]["ffmpeg"])
        if report["qualification"] != "passed" or Path(entry).name != executable:
            raise KeyError("qualification")
        notices = (FFMPEG_LICENSE, FFMPEG_GPL, FFMPEG_SOURCE)
        sources = {executable: entry, **{name: name for name in notices}}
        expected = {name: files[item]["sha256"] for name, item in sources.items()}
        archive = report["archive"]["checksum"].removeprefix("sha256:")
        if (
            expected[FFMPEG_GPL] != FFMPEG_GPL_SHA256
            or expected[FFMPEG_SOURCE]
            != hashlib.sha256(ffmpeg_source_notice(report["version"], archive)).hexdigest()
        ):
            raise KeyError("notices")
        receipt = {
            "version": report["version"],
            "archiveSha256": archive,
            "sourceLockfileSha256": report["sourceLockfileSha256"],
            "inputSha256": expected[executable],
            "entryPoint": f"{FFMPEG_FOLDER}/{executable}",
        }
        for item in sources.values():
            path = component / "media" / item
            for parent in Path(item).parents:
                if parent != Path(".") and not stat.S_ISDIR(
                    regular(component / "media" / parent).st_mode
                ):
                    raise KeyError(item)
            if not stat.S_ISREG(regular(path).st_mode):
                raise KeyError(item)
    except (FileNotFoundError, KeyError, TypeError, ValueError) as error:
        raise BuildError("runtime_ffmpeg_component_invalid") from error
    destination = payload / FFMPEG_FOLDER
    destination.mkdir()
    for name, digest in expected.items():
        shutil.copyfile(component / "media" / sources[name], destination / name)
        if sha256(destination / name) != digest:
            raise BuildError("runtime_ffmpeg_digest_mismatch")
    (destination / executable).chmod(0o755)
    return receipt


def build(
    source: Path, output: Path, revision: str, epoch: int, profile_name: str,
    qwen: tuple[Path, str] | None = None,
) -> None:
    source = source.resolve(strict=True)
    output = output.absolute()
    if output.exists() or output.is_symlink() or not output.parent.is_dir():
        raise BuildError("runtime_output_must_be_new")
    if not re.fullmatch(r"[a-f0-9]{40}", revision) or not 1 <= epoch < 2**63:
        raise BuildError("runtime_manifest_invalid")
    profiles = json.loads(
        (Path(__file__).parent.parent / "runtime/profiles.json").read_text()
    )["profiles"]
    profile = profiles.get(profile_name)
    if not profile:
        raise BuildError("runtime_profile_unknown")
    accelerated = profile["provider"] != CPU_PROVIDER
    base = profiles.get("cpu-ort", {})
    system = {"Darwin": "macos", "Windows": "windows", "Linux": "linux"}.get(
        platform.system(), "unsupported"
    )
    architecture = {
        "arm64": "aarch64",
        "aarch64": "aarch64",
        "AMD64": "x86_64",
        "x86_64": "x86_64",
    }.get(platform.machine(), "unsupported")
    if f"{system}-{architecture}" not in profile["targets"]:
        raise BuildError("runtime_target_unqualified")
    qwen_capable = {
        "cpu-ort",
        "coreml-ort",
        "cuda-ort",
        "openvino-ort",
        "rocm-ort",
        "pro-gpu-cuda",
        "pro-gpu-mps",
    }
    if qwen is not None and profile_name not in qwen_capable:
        raise BuildError("runtime_qwen_target_unqualified")
    # The processor manifest of an accelerated pack is the processor provider of the same
    # payload: the cpu-ort dependency set itself for CoreML, and for CUDA and OpenVINO the
    # processor provider of their own onnxruntime build, on the same Python.
    if accelerated and (
        (system, architecture)
        not in ACCELERATED_TARGETS.get(profile["provider"], set())
        or base.get("provider") != CPU_PROVIDER
        or f"{system}-{architecture}" not in base.get("targets", [])
        or any(
            base.get(key) != profile[key]
            for key in (
                ("python", "uv", "extra")
                if profile["provider"] == "CoreMLExecutionProvider"
                else ("python", "uv")
            )
        )
    ):
        raise BuildError("runtime_profile_base_mismatch")
    uv = shutil.which("uv")
    git = shutil.which("git")
    if not uv or not git:
        raise BuildError("runtime_build_tools_missing")
    with tempfile.TemporaryDirectory(
        prefix=f".{output.name}-", dir=output.parent
    ) as temporary:
        work = Path(temporary)
        env = build_environment(work, dict(os.environ))
        env["FRAMELEAF_BUILD_ERROR_LOG"] = str(
            output.parent / f".{output.name}.error.log"
        )
        remote = run([git, "remote", "get-url", "origin"], cwd=source, env=env)
        if remote not in {
            "https://github.com/Frameleaf/frameleaf-app.git",
            "https://github.com/Frameleaf/frameleaf-app",
            "git@github.com:Frameleaf/frameleaf-app.git",
        }:
            raise BuildError("runtime_source_repository_unapproved")
        if (
            not re.fullmatch(r"[a-f0-9]{40}", revision)
            or run([git, "rev-parse", "HEAD"], cwd=source, env=env) != revision
        ):
            raise BuildError("runtime_source_revision_mismatch")
        if run(
            [
                git,
                "status",
                "--porcelain",
                "--untracked-files=all",
                "--",
                "machine-learning",
            ],
            cwd=source,
            env=env,
        ):
            raise BuildError("runtime_source_dirty")
        tracked = run(
            [
                git,
                "ls-tree",
                "-r",
                "--name-only",
                revision,
                "--",
                "machine-learning/frameleaf_ml",
            ],
            cwd=source,
            env=env,
        ).splitlines()
        module_namespace = source_package(tracked)
        metal_observer = profile["provider"] == "CoreMLExecutionProvider"
        if metal_observer and "machine-learning/frameleaf_ml/native_device.py" not in tracked:
            raise BuildError("runtime_observer_source_incompatible")
        uv_version = run([uv, "--version"], cwd=work, env=env)
        if uv_version.split()[1] != profile["uv"]:
            raise BuildError("runtime_uv_version_mismatch")
        bundle = work / "bundle"
        bundle.mkdir()
        payload = bundle / "payload"
        payload.mkdir()
        requirements = payload / "requirements.txt"
        ml = work / "project"
        ml.mkdir()
        for name in ("pyproject.toml", "uv.lock", "README.md"):
            (ml / name).write_bytes(
                git_blob(git, source, revision, f"machine-learning/{name}", env)
            )
        export = [
            uv,
            "--no-config",
            "export",
            "--frozen",
            "--extra",
            profile.get("uvExtra", profile["extra"]),
            "--no-dev",
            "--no-emit-project",
            "--no-header",
        ]
        # The full lock still pins the setuptools that builds ANTLR, even once torch is pruned.
        locked = work / "locked-requirements.txt"
        run([*export, "--output-file", locked], cwd=ml, env=env)
        pruned = (
            ()
            if profile_name in {"pro-gpu-cuda", "pro-gpu-mps"}
            else DESKTOP_UNUSED
        )
        run(
            [
                *export,
                *(arg for name in pruned for arg in ("--prune", name)),
                "--output-file",
                requirements,
            ],
            cwd=ml,
            env=env,
        )
        pins = target_pins(profile, f"{system}-{architecture}")
        requirements.write_text(pinned_requirements(requirements.read_text(), pins))
        validate_requirements(requirements.read_text())
        downloads = work / "python-downloads"
        run(
            [
                uv,
                "--no-config",
                "python",
                "install",
                profile["python"],
                "--install-dir",
                downloads,
                "--no-bin",
                "--no-registry",
            ],
            cwd=work,
            env=env,
        )
        prefix = payload / "python"
        copy_python(downloaded_python(downloads), prefix)
        original_commands = set(
            (prefix / ("Scripts" if os.name == "nt" else "bin")).glob("*")
        )
        executable = prefix / (
            "python.exe"
            if os.name == "nt"
            else f"bin/python{'.'.join(profile['python'].split('.')[:2])}"
        )
        build_tools = payload / "build-requirements.txt"
        build_tools.write_text(
            source_build_requirements(requirements.read_text(), locked.read_text())
        )
        # Only the legacy lock-hashed ANTLR dependency may execute a source backend.
        if build_tools.stat().st_size:
            run(
                [
                    uv,
                    "--no-config",
                    "pip",
                    "install",
                    "--python",
                    executable,
                    "--break-system-packages",
                    "--require-hashes",
                    "--no-deps",
                    "--only-binary",
                    ":all:",
                    "-r",
                    build_tools,
                ],
                cwd=work,
                env=env,
            )
        rest, feed_block, feed_index = feed_requirements(
            profile["provider"], requirements.read_text()
        )
        usual, from_feed = requirements, work / "feed-requirements.txt"
        if feed_index:
            usual = work / "usual-requirements.txt"
            usual.write_text(rest)
            from_feed.write_text(feed_block)
        run(
            [
                uv,
                "--no-config",
                "pip",
                "install",
                "--python",
                executable,
                "--break-system-packages",
                "--require-hashes",
                "--no-deps",
                "--only-binary",
                ":all:",
                *(
                    [
                        "--no-binary",
                        "antlr4-python3-runtime",
                        "--no-build-isolation-package",
                        "antlr4-python3-runtime",
                    ]
                    if build_tools.stat().st_size
                    else []
                ),
                *dependency_indexes(system, architecture, profile["provider"]),
                "-r",
                usual,
            ],
            cwd=work,
            env=env,
        )
        if feed_index:
            run(
                [
                    uv,
                    "--no-config",
                    "pip",
                    "install",
                    "--python",
                    executable,
                    "--break-system-packages",
                    "--require-hashes",
                    "--no-deps",
                    "--only-binary",
                    ":all:",
                    "--default-index",
                    feed_index,
                    "-r",
                    from_feed,
                ],
                cwd=work,
                env=env,
            )

        commands = prefix / ("Scripts" if os.name == "nt" else "bin")
        # Console entry points embed the build path; the app uses only fixed Python modules.
        for command in commands.glob("*"):
            if command not in original_commands:
                if not command.is_file() or command.is_symlink():
                    raise BuildError("runtime_console_artifact_invalid")
                command.unlink()
        paths = json.loads(
            run(
                [
                    executable,
                    "-I",
                    "-B",
                    "-c",
                    "import json,sys,sysconfig; print(json.dumps({'version':sys.version.split()[0],'site':sysconfig.get_path('purelib')}))",
                ],
                cwd=work,
                env=env,
            )
        )
        if paths["version"] != profile["python"] or not Path(
            paths["site"]
        ).resolve().is_relative_to(prefix.resolve()):
            raise BuildError("runtime_python_prefix_escape")
        site = Path(paths["site"])
        for name in tracked:
            relative(name)
            target = site / Path(name).relative_to("machine-learning")
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(git_blob(git, source, revision, name, env))
        # The photo rules the restoration container shares with `native_restoration`, beside the library.
        rules = "machine-learning/video-restoration/runtimes"
        if "machine-learning/frameleaf_ml/native_restoration.py" in tracked:
            folder = site / "frameleaf_ml/video_restoration/runtimes"
            folder.mkdir()
            for name in ("photo_repair.py", "colourise.py"):
                (folder / name).write_bytes(
                    git_blob(git, source, revision, f"{rules}/{name}", env)
                )
        if metal_observer:
            component = work / "metal-observer"
            run(
                [
                    sys.executable,
                    "-B",
                    Path(__file__).with_name("build_coreml_observer.py"),
                    "--output",
                    component,
                ],
                cwd=work,
                env=env,
            )
            stage_metal_observer(payload, component)
        notices = payload / "licenses"
        notices.mkdir()
        (notices / "Frameleaf-AGPL-3.0.txt").write_bytes(
            git_blob(git, source, revision, "LICENSE", env)
        )
        third_party = source / "licenses/THIRD-PARTY-NOTICES.md"
        if third_party.is_file():
            (notices / third_party.name).write_bytes(
                git_blob(git, source, revision, "licenses/THIRD-PARTY-NOTICES.md", env)
            )
        ffmpeg_receipt = None
        if profile_name in FFMPEG_PROFILES:
            ffmpeg_receipt = stage_ffmpeg(
                qualified_ffmpeg(source, revision, work), payload, system
            )
        receipt = {
            "schemaVersion": 1,
            "sourceRepository": "Frameleaf/frameleaf-app",
            "sourceRevision": revision,
            "uv": uv_version,
            "uvExecutableSha256": sha256(Path(uv).resolve()),
            "python": profile["python"],
            "profile": profile_name,
            "lockSha256": sha256(ml / "uv.lock"),
            "projectSha256": sha256(ml / "pyproject.toml"),
            "requirementsSha256": sha256(requirements),
            "buildRequirementsSha256": sha256(build_tools),
            "sourceBuildAllowlist": ["antlr4-python3-runtime==4.9.3"]
            if build_tools.stat().st_size
            else [],
            # What this target installs instead of the version the source locks.
            **({"targetPins": pins} if pins else {}),
            **({"ffmpeg": ffmpeg_receipt} if ffmpeg_receipt else {}),
        }
        qwen_relative = None
        if qwen is not None:
            qwen_binary = stage_qwen_binary(*qwen, site, notices, system)
            qwen_relative = qwen_binary.relative_to(payload)
            receipt["qwenLlama"] = {"sourceRevision": QWEN_LLAMA_REVISION, "inputBinarySha256": qwen[1]}
        (payload / "provenance.json").write_text(
            json.dumps(receipt, sort_keys=True) + "\n"
        )
        relocated = work / "relocated-bundle"
        python_relative = executable.relative_to(payload)
        bundle.rename(relocated)
        bundle = relocated
        payload = bundle / "payload"
        executable = payload / python_relative
        smoke_env = {**env, "MACHINE_LEARNING_MODEL_DOWNLOADS": "false"}
        smoke = json.loads(
            run(
                [
                    executable,
                    "-I",
                    "-B",
                    "-c",
                    "import json,sys,onnxruntime; "
                    f"import {module_namespace}.native_runtime,{module_namespace}.native_qualification; "
                    "print(json.dumps({'prefix':sys.prefix,'providers':onnxruntime.get_available_providers()}))",
                ],
                cwd=work,
                env=smoke_env,
            )
        )
        backend_provider = {
            "ProGpuCuda": "CUDAExecutionProvider",
            "ProGpuMps": CPU_PROVIDER,
        }.get(profile["provider"], profile["provider"])
        providers = set(smoke["providers"])
        if (
            Path(smoke["prefix"]).resolve() != (payload / "python").resolve()
            or CPU_PROVIDER not in providers
            or (backend_provider not in providers and profile["provider"] not in providers)
        ):
            raise BuildError("runtime_relocation_failed")
        if profile["provider"] in {"ProGpuCuda", "ProGpuMps"}:
            run(
                [
                    executable,
                    "-I",
                    "-B",
                    "-c",
                    f"import {module_namespace}.video_restoration",
                ],
                cwd=work,
                env=smoke_env,
            )
        if ffmpeg_receipt:
            # From its final place, like the interpreter above.
            banner = run([payload / ffmpeg_receipt["entryPoint"], "-version"], cwd=work, env=smoke_env)
            if not banner.startswith(
                "ffmpeg version " + ffmpeg_receipt["version"].rsplit("-", 1)[0]
            ):
                raise BuildError("runtime_ffmpeg_version_mismatch")
        if qwen_relative is not None:
            # First execution of a freshly copied Metal-enabled llama-server on macOS runners
            # can take ~30-40s under syspolicyd/Gatekeeper scanning before printing --version.
            qwen_env = dict(smoke_env)
            cuda_stub_dir = os.environ.get("FRAMELEAF_CUDA_STUB_DIR")
            if system == "linux" and cuda_stub_dir:
                existing_ld = qwen_env.get("LD_LIBRARY_PATH", "")
                qwen_env["LD_LIBRARY_PATH"] = (
                    f"{cuda_stub_dir}:{existing_ld}" if existing_ld else cuda_stub_dir
                )
            version = subprocess.run(
                [payload / qwen_relative, "--version"], cwd=work, env=qwen_env,
                capture_output=True, check=True, timeout=90,
            )
            if not re.search(rb"\b" + QWEN_LLAMA_REVISION[:9].encode() + rb"[a-f0-9]*\b", version.stdout + version.stderr):
                raise BuildError("runtime_qwen_revision_unverified")
        if metal_observer:
            # The collector must load from its relocated place; a device is not required to build.
            loaded = run(
                [
                    executable,
                    "-I",
                    "-B",
                    "-c",
                    "import ctypes,sys; sys.path.insert(0,sys.argv[1]); "
                    "import frameleaf_desktop_ml.entry,frameleaf_desktop_ml.metal_inference; "
                    "print(ctypes.CDLL(sys.argv[1]+'/frameleaf_desktop_ml/_frameleaf_coreml_observer.dylib')"
                    ".fl_gpu_abi_version())",
                    payload / "private",
                ],
                cwd=work,
                env=smoke_env,
            )
            if loaded != "1":
                raise BuildError("runtime_device_observer_invalid")
        for name, provider in [("manifest.json", CPU_PROVIDER)] + (
            [(ACCELERATED_MANIFEST, profile["provider"])] if accelerated else []
        ):
            value = manifest(
                payload,
                executable.relative_to(payload).as_posix(),
                revision,
                epoch,
                system,
                architecture,
                provider,
                module_namespace,
                metal_observer=metal_observer,
            )
            (bundle / name).write_text(
                json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n"
            )
        if run([git, "rev-parse", "HEAD"], cwd=source, env=env) != revision:
            raise BuildError("runtime_source_revision_changed")
        # Immutable Git blobs preserve the preprocessing identity on CRLF checkouts too.
        if run(
            [
                git,
                "status",
                "--porcelain",
                "--untracked-files=all",
                "--",
                "machine-learning",
            ],
            cwd=source,
            env=env,
        ):
            raise BuildError("runtime_source_changed_during_build")
        bundle.rename(output)


def main() -> None:
    # The FFmpeg builder imports this file by name: one module, so one BuildError.
    sys.modules.setdefault("build_runtime", sys.modules[__name__])
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--epoch", type=int, required=True)
    parser.add_argument("--profile", default="cpu-ort")
    parser.add_argument("--qwen-runtime", type=Path, help="Directory holding an offline-built llama-server and its license")
    parser.add_argument("--qwen-sha256", help="Expected SHA-256 of the candidate llama-server")
    args = parser.parse_args()
    if (args.qwen_runtime is None) != (args.qwen_sha256 is None):
        parser.error("Qwen runtime staging requires both --qwen-runtime and --qwen-sha256")
    qwen = (args.qwen_runtime, args.qwen_sha256) if args.qwen_runtime is not None else None
    try:
        build(args.source, args.output, args.revision, args.epoch, args.profile, qwen)
    except (BuildError, OSError, subprocess.SubprocessError) as error:
        parser.exit(
            1, f"{error if isinstance(error, BuildError) else 'runtime_build_failed'}\n"
        )
    print(
        "Unsigned private runtime constructed; signing, installation and hardware acceptance remain separate"
    )


if __name__ == "__main__":
    main()
