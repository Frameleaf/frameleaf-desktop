"""Qualify catalogue models with a built processor pack, as the app does after installing it.

    python tools/qualify_runtime_models.py [--staged <model root>] <pack> <work folder> <model name>...

For each named model, every processor profile the catalogue has for the pack's source is run:
the model is staged with the pack's own staging command (a download from the model hub), then
the pack's qualification command runs the profile's fixture and compares the output with the
catalogue's expected output. FD-6: this is what shows a pack whose onnxruntime differs from the
one the runtime source locks (Intel macOS) still produces the catalogue's results.

FD-31: `--staged` takes a model root the app's own download code filled (Frameleaf's Hugging Face
organisation at a pinned commit, hash-checked; `cargo test -- --ignored
stage_catalogue_models_for_qualification`) instead of the pack's staging command, and runs offline
with the thread settings the app gives a qualification.
"""

import base64
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def main(arguments):
    staged = None
    if arguments[:1] == ["--staged"]:
        staged, arguments = Path(arguments[1]).resolve(), arguments[2:]
    pack, work, names = Path(arguments[0]).resolve(), Path(arguments[1]).resolve(), arguments[2:]
    manifest = json.loads((pack / "manifest.json").read_text())
    python = pack / "payload" / manifest["python"]
    namespace = manifest.get("moduleNamespace", "frameleaf_ml")
    catalogue = json.loads((ROOT / "runtime/model-catalogue.json").read_text())
    cache = work / "cache"
    cache.mkdir(parents=True)
    environment = {
        "PATH": os.defpath,
        "HOME": str(work),
        "TMPDIR": str(work),
        "HF_HUB_DISABLE_TELEMETRY": "1",
        "MACHINE_LEARNING_CACHE_FOLDER": str(cache),
        **({"SystemRoot": os.environ["SystemRoot"]} if "SystemRoot" in os.environ else {}),
    }
    if staged:
        environment |= {
            "HF_HUB_OFFLINE": "1",
            "OMP_NUM_THREADS": "1",
            "MACHINE_LEARNING_MODEL_INTRA_OP_THREADS": "4",
            "MACHINE_LEARNING_MODEL_INTER_OP_THREADS": "1",
            "MACHINE_LEARNING_REQUEST_THREADS": "1",
        }
    failed = False
    for name in names:
        profiles = [
            profile
            for profile in catalogue["profiles"]
            if profile["modelName"] == name
            and profile["runtimeSourceRevision"] == manifest["sourceRevision"]
            and profile["spec"]["provider"] == manifest["provider"]
        ]
        if not profiles:
            print(f"{name}: the catalogue has no {manifest['provider']} profile for this pack's source")
            failed = True
        for index, profile in enumerate(profiles):
            spec = profile["spec"]
            models = staged / profile["modelSnapshotRevision"] if staged else cache
            for model in spec["models"] if not staged else []:
                options = spec["entries"][model["task"]][model["type"]].get("options", {})
                subprocess.run(
                    [python, "-I", "-B", "-m", f"{namespace}.staging", "--task", model["task"], "--type", model["type"],
                     "--model", model["name"], "--options", json.dumps(options)],
                    env=environment, cwd=work, check=True, timeout=1800,
                )  # fmt: skip
            folder = work / f"{name}-{index}"
            folder.mkdir()
            (folder / "spec.json").write_text(json.dumps(spec))
            fixture_b64 = profile.get("fixtureBase64") or catalogue.get("fixtures", {})[spec["fixtureSha256"]]
            (folder / spec["fixtureFile"]).write_bytes(base64.b64decode(fixture_b64))
            report = folder / "report.json"
            result = subprocess.run(
                [python, "-I", "-B", "-m", f"{namespace}.native_qualification", "--spec", folder / "spec.json",
                 "--cache-dir", models, "--output", report],
                env=environment, cwd=work, timeout=spec["deadlineSeconds"] + 60,
            )  # fmt: skip
            value = json.loads(report.read_text()) if report.is_file() else {}
            runtime = value.get("runtime", {})
            print(
                f"{name} ({profile['workload']}, {spec['fixtureKind']}): {value.get('state')} "
                f"{value.get('reason') or ''} onnxruntime {runtime.get('ort')} {runtime.get('architecture')} "
                f"cold {value.get('coldMilliseconds', 0):.0f} ms warm {value.get('warmMilliseconds', 0):.0f} ms"
            )
            if result.returncode or value.get("state") != "ready-cpu":
                failed = True
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
