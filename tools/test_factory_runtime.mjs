import { spawnSync } from "node:child_process";
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash, generateKeyPairSync } from "node:crypto";
import {
  mkdtemp,
  mkdir,
  readFile,
  realpath,
  rm,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  factoryProfileFor,
  factorySourceRevision,
  factorySourceRevisionFor,
  signFactoryRuntime,
} from "./factory_runtime.mjs";
import { packageConfiguration } from "./package_desktop.mjs";

async function fixture(t, changes = {}) {
  const root = await mkdtemp(
    join(await realpath(tmpdir()), "frameleaf-factory-"),
  );
  t.after(() => rm(root, { recursive: true, force: true }));
  await mkdir(join(root, "payload"));
  const platform = { darwin: "macos", win32: "windows", linux: "linux" }[
    process.platform
  ];
  const architecture = { arm64: "aarch64", x64: "x86_64" }[process.arch];
  const manifest = {
    schemaVersion: 1,
    protocolVersion: 1,
    epoch: 2,
    platform,
    architecture,
    provider: "CPUExecutionProvider",
    python: "python",
    sourceRevision: factorySourceRevisionFor(`${platform}-${architecture}`),
    moduleNamespace: "frameleaf_ml",
    ...changes,
  };
  const files = {
    python: Buffer.from("fixture"),
    "provenance.json": Buffer.from(
      JSON.stringify({
        schemaVersion: 1,
        sourceRepository: "Frameleaf/frameleaf-app",
        sourceRevision: manifest.sourceRevision,
        profile: "cpu-ort",
        python: "3.12.13",
      }),
    ),
  };
  manifest.files = {};
  for (const [name, bytes] of Object.entries(files)) {
    await writeFile(join(root, "payload", name), bytes);
    manifest.files[name] = {
      bytes: bytes.length,
      sha256: createHash("sha256").update(bytes).digest("hex"),
    };
  }
  await writeFile(join(root, "manifest.json"), JSON.stringify(manifest));
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const policy = {
    schemaVersion: 1,
    minimumRuntimeEpoch: 2,
    keys: [
      {
        id: "fixture",
        publicKeyHex: publicKey
          .export({ format: "der", type: "spki" })
          .subarray(-32)
          .toString("hex"),
      },
    ],
  };
  return {
    root,
    target: `${platform}-${architecture}`,
    policy,
    privatePem: privateKey.export({ format: "pem", type: "pkcs8" }),
  };
}

test("factory archives use an approved source and a signature accepted by packaging", async (t) => {
  assert.match(factorySourceRevision, /^[a-f0-9]{40}$/);
  const f = await fixture(t);
  const receipt = await signFactoryRuntime(
    f.root,
    f.target,
    2,
    f.privatePem,
    f.policy,
  );
  assert.equal(receipt.sourceRevision, factorySourceRevisionFor(f.target));
  assert.equal((await readFile(join(f.root, "manifest.sig"))).length, 64);
});

for (const [label, changes, target] of [
  ["unapproved source", { sourceRevision: "a".repeat(40) }],
  ["wrong epoch", { epoch: 3 }],
  ["wrong provider", { provider: "CoreMLExecutionProvider" }],
  ["wrong target", {}, "windows-aarch64"],
  ["candidate target mismatch", { architecture: "unsupported" }],
]) {
  test(`factory signing refuses ${label} before creating a signature`, async (t) => {
    const f = await fixture(t, changes);
    await assert.rejects(
      signFactoryRuntime(f.root, target ?? f.target, 2, f.privatePem, f.policy),
      /runtime_factory_candidate_unapproved/,
    );
    await assert.rejects(readFile(join(f.root, "manifest.sig")), {
      code: "ENOENT",
    });
  });
}

test("factory signing retains the existing payload-integrity refusal", async (t) => {
  const f = await fixture(t);
  await writeFile(join(f.root, "payload", "python"), "tampered");
  await assert.rejects(
    signFactoryRuntime(f.root, f.target, 2, f.privatePem, f.policy),
    /runtime_/,
  );
  await assert.rejects(readFile(join(f.root, "manifest.sig")), {
    code: "ENOENT",
  });
});

test("factory CLI never prints private-key parser input", async (t) => {
  const f = await fixture(t);
  const secret = "private-fixture-value-never-in-logs";
  const result = spawnSync(
    process.execPath,
    ["tools/factory_runtime.mjs", f.root, f.target, "2"],
    {
      input: `-----BEGIN PRIVATE KEY-----\n${secret}\n-----END PRIVATE KEY-----\n`,
      encoding: "utf8",
      timeout: 10000,
    },
  );
  assert.equal(result.status, 1);
  assert.equal(result.stdout, "");
  assert.equal(result.stderr.trim(), "runtime_factory_signing_failed");
  assert(!result.stderr.includes(secret));
  await assert.rejects(readFile(join(f.root, "manifest.sig")), {
    code: "ENOENT",
  });
});

test("factory builds Linux ARM from the common catalogue source, not a source without profiles", async (t) => {
  const platform = Object.getOwnPropertyDescriptor(process, "platform");
  const arch = Object.getOwnPropertyDescriptor(process, "arch");
  try {
    Object.defineProperty(process, "platform", { ...platform, value: "linux" });
    Object.defineProperty(process, "arch", { ...arch, value: "arm64" });
    const sourceRevision = factorySourceRevisionFor("linux-aarch64");
    assert.equal(sourceRevision, factorySourceRevision);
    const f = await fixture(t, { sourceRevision });
    const receipt = await signFactoryRuntime(
      f.root,
      f.target,
      2,
      f.privatePem,
      f.policy,
    );
    assert.equal(receipt.sourceRevision, sourceRevision);
    // 94d52a82 has no catalogue profile on the server or here: a runtime built from it runs no model.
    const old = await fixture(t, {
      sourceRevision: "94d52a8244da0edfa9f680a3b357fdccbc0ad7e8",
    });
    await assert.rejects(
      signFactoryRuntime(old.root, old.target, 2, old.privatePem, old.policy),
      /runtime_factory_candidate_unapproved/,
    );
    await assert.rejects(readFile(join(old.root, "manifest.sig")), {
      code: "ENOENT",
    });
  } finally {
    Object.defineProperty(process, "platform", platform);
    Object.defineProperty(process, "arch", arch);
  }
});

test("factory keeps the common source outside the explicit ARM recipe", () => {
  for (const target of [
    "macos-aarch64",
    "macos-x86_64",
    "linux-x86_64",
    "windows-x86_64",
  ])
    assert.equal(factorySourceRevisionFor(target), factorySourceRevision);
  assert.throws(
    () => factorySourceRevisionFor("windows-aarch64"),
    /runtime_factory_source_invalid/,
  );
});

// FD-56: the accelerated pack is the factory's normal output where exactly one profile is
// approved (Apple Silicon); a CUDA or OpenVINO pack is built only when it is named.
test("factory picks the accelerated profile only where one is approved or named", () => {
  for (const choice of [true, "default"])
    assert.equal(factoryProfileFor("macos-aarch64", choice), "coreml-ort");
  for (const choice of [false, "none"])
    assert.equal(factoryProfileFor("macos-aarch64", choice), "cpu-ort");
  for (const target of ["macos-x86_64", "linux-x86_64", "linux-aarch64", "windows-x86_64"])
    for (const choice of [true, "default", false, "none"])
      assert.equal(factoryProfileFor(target, choice), "cpu-ort");
  for (const [name, targets] of [
    ["cuda-ort", ["linux-x86_64", "windows-x86_64"]],
    ["openvino-ort", ["linux-x86_64", "windows-x86_64"]],
  ]) {
    for (const target of targets)
      assert.equal(factoryProfileFor(target, name), name);
    // Targets that do not approve it keep their usual pack.
    assert.equal(factoryProfileFor("macos-aarch64", name), "coreml-ort");
    assert.equal(factoryProfileFor("linux-aarch64", name), "cpu-ort");
  }
  for (const choice of ["cpu-ort", "unknown", "constructor", "", undefined, 1])
    assert.throws(
      () => factoryProfileFor("linux-x86_64", choice),
      /runtime_factory_profile_invalid/,
    );
  assert.throws(
    () => factoryProfileFor("windows-aarch64", true),
    /runtime_factory_source_invalid/,
  );
});

test("an accelerated pack builds its own profile's source and the processor pack the common one", () => {
  const coreml = factorySourceRevisionFor("macos-aarch64", "coreml-ort");
  assert.match(coreml, /^[a-f0-9]{40}$/);
  assert.equal(factorySourceRevisionFor("linux-x86_64", "cuda-ort"), coreml);
  assert.equal(factorySourceRevisionFor("linux-x86_64", "openvino-ort"), coreml);
  assert.equal(factorySourceRevisionFor("windows-x86_64", "cuda-ort"), coreml);
  assert.equal(factorySourceRevisionFor("macos-aarch64"), factorySourceRevision);
  // A profile is never built for a target that does not approve it.
  for (const [target, name] of [
    ["linux-x86_64", "coreml-ort"],
    ["macos-aarch64", "cuda-ort"],
    ["linux-aarch64", "openvino-ort"],
    ["linux-x86_64", "unknown"],
    ["linux-x86_64", "constructor"],
  ])
    assert.throws(
      () => factorySourceRevisionFor(target, name),
      /runtime_factory_source_invalid/,
    );
});

test("factory signs both manifests of an accelerated pack and refuses a foreign accelerated source", async (t) => {
  const platform = Object.getOwnPropertyDescriptor(process, "platform");
  const arch = Object.getOwnPropertyDescriptor(process, "arch");
  const pack = async (acceleratedSource, source = "coreml-ort") => {
    const f = await fixture(t, {
      moduleNamespace: "frameleaf_ml",
      sourceRevision: factorySourceRevisionFor("macos-aarch64", source),
    });
    const manifest = JSON.parse(await readFile(join(f.root, "manifest.json")));
    const add = async (name, bytes) => {
      await mkdir(join(f.root, "payload", name, ".."), { recursive: true });
      await writeFile(join(f.root, "payload", name), bytes);
      manifest.files[name] = {
        bytes: bytes.length,
        sha256: createHash("sha256").update(bytes).digest("hex"),
      };
    };
    await add(
      "provenance.json",
      Buffer.from(
        JSON.stringify({
          schemaVersion: 1,
          sourceRepository: "Frameleaf/frameleaf-app",
          sourceRevision: manifest.sourceRevision,
          profile: "coreml-ort",
          python: "3.12.13",
        }),
      ),
    );
    for (const name of [
      "__init__.py",
      "entry.py",
      "metal_observer.py",
      "metal_inference.py",
      "_frameleaf_coreml_observer.dylib",
    ])
      await add(`private/frameleaf_desktop_ml/${name}`, Buffer.from(name));
    await writeFile(join(f.root, "manifest.json"), JSON.stringify(manifest));
    await writeFile(
      join(f.root, "manifest-accelerated.json"),
      JSON.stringify({
        ...manifest,
        ...acceleratedSource,
        provider: "CoreMLExecutionProvider",
        deviceObserver: { kind: "metal-v1" },
      }),
    );
    return f;
  };
  try {
    Object.defineProperty(process, "platform", { ...platform, value: "darwin" });
    Object.defineProperty(process, "arch", { ...arch, value: "arm64" });
    const f = await pack({});
    const receipt = await signFactoryRuntime(f.root, f.target, 2, f.privatePem, f.policy);
    assert.equal((await readFile(join(f.root, "manifest.sig"))).length, 64);
    assert.equal((await readFile(join(f.root, "manifest-accelerated.sig"))).length, 64);
    assert.notEqual(receipt.accelerated.manifestSha256, receipt.manifestSha256);
    const foreign = await pack({ epoch: 3 });
    await assert.rejects(
      signFactoryRuntime(foreign.root, foreign.target, 2, foreign.privatePem, foreign.policy),
      /runtime_accelerated_manifest_mismatch/,
    );
    for (const name of ["manifest.sig", "manifest-accelerated.sig"])
      await assert.rejects(readFile(join(foreign.root, name)), { code: "ENOENT" });
    // FD-56: an accelerated pack built from the processor profile's source is not the approved
    // CoreML runtime (the catalogue has no reason to trust that source for it).
    if (factorySourceRevisionFor("macos-aarch64") !== factorySourceRevisionFor("macos-aarch64", "coreml-ort")) {
      const stale = await pack({}, "cpu-ort");
      await assert.rejects(
        signFactoryRuntime(stale.root, stale.target, 2, stale.privatePem, stale.policy),
        /runtime_factory_candidate_unapproved/,
      );
      for (const name of ["manifest.sig", "manifest-accelerated.sig"])
        await assert.rejects(readFile(join(stale.root, name)), { code: "ENOENT" });
    }
  } finally {
    Object.defineProperty(process, "platform", platform);
    Object.defineProperty(process, "arch", arch);
  }
});

// FD-107: the renderer is a folder of its own beside the runtime, with its own signed manifest.
async function addRenderer(f, changes = {}) {
  const [platform, architecture] = f.target.split("-");
  const folder = join(f.root, "studio-renderer");
  await mkdir(join(folder, "payload"), { recursive: true });
  const names = ["worker", "node", "browser", "ffmpeg", "ffprobe"];
  if (platform !== "windows") names.push("guard");
  const files = {};
  for (const name of names) {
    await writeFile(join(folder, "payload", name), name);
    files[name] = {
      bytes: name.length,
      sha256: createHash("sha256").update(name).digest("hex"),
    };
  }
  await writeFile(
    join(folder, "manifest.json"),
    JSON.stringify({
      schemaVersion: 1,
      component: "studio-renderer",
      platform,
      architecture,
      sourceRevision: "a".repeat(40),
      studioEngine: "b".repeat(40),
      entryPoints: Object.fromEntries(names.map((name) => [name, name])),
      files,
      ...changes,
    }),
  );
  return folder;
}

test("the Studio renderer is signed with the runtime and packaged beside it", async (t) => {
  const f = await fixture(t);
  const folder = await addRenderer(f);
  const receipt = await signFactoryRuntime(f.root, f.target, 2, f.privatePem, f.policy);
  assert.equal(receipt.studioRenderer.studioEngine, "b".repeat(40));
  const { bundle } = await packageConfiguration(f.root, f.policy);
  const names = ["manifest.json", "manifest.sig", "payload"];
  if (process.platform === "linux") {
    for (const kind of ["deb", "appimage"])
      for (const name of names)
        assert.equal(
          bundle.linux[kind].files[`/usr/share/Frameleaf/native-runtime/studio-renderer/${name}`],
          join(folder, name),
        );
    // Only a package can install the profile the browser's sandbox needs on Ubuntu.
    assert.ok(bundle.linux.deb.files["/usr/share/Frameleaf/apparmor/frameleaf-studio-renderer"]);
    assert.match(await readFile(bundle.linux.deb.postInstallScript, "utf8"), /^#!\/bin\/sh\n/);
    assert.match(await readFile(bundle.linux.deb.postRemoveScript, "utf8"), /^#!\/bin\/sh\n/);
    assert.equal(bundle.linux.appimage.postInstallScript, undefined);
  } else {
    for (const name of names)
      assert.equal(bundle.resources[join(folder, name)], `native-runtime/studio-renderer/${name}`);
  }
  await writeFile(join(folder, "payload", "browser"), "browseR");
  await assert.rejects(packageConfiguration(f.root, f.policy), /runtime_artifact_changed/);
  await writeFile(join(folder, "payload", "browser"), "browser");
  await writeFile(join(folder, "manifest.sig"), Buffer.alloc(64));
  await assert.rejects(packageConfiguration(f.root, f.policy), /runtime_signature_invalid/);
  await rm(join(folder, "manifest.sig"));
  await assert.rejects(packageConfiguration(f.root, f.policy), { code: "ENOENT" });
});

test("an installer without a Studio renderer is packaged as before", async (t) => {
  const f = await fixture(t);
  const receipt = await signFactoryRuntime(f.root, f.target, 2, f.privatePem, f.policy);
  assert.equal(receipt.studioRenderer, undefined);
  const config = JSON.stringify(await packageConfiguration(f.root, f.policy));
  assert.doesNotMatch(config, /studio-renderer|postInstallScript/);
});

for (const [label, changes] of [
  ["another platform", { platform: "plan9" }],
  ["no engine", { studioEngine: undefined }],
  ["an entry point outside its list", { files: {} }],
]) {
  test(`a Studio renderer with ${label} is not signed`, async (t) => {
    const f = await fixture(t);
    const folder = await addRenderer(f, changes);
    await assert.rejects(
      signFactoryRuntime(f.root, f.target, 2, f.privatePem, f.policy),
      /runtime_studio_manifest_invalid/,
    );
    await assert.rejects(readFile(join(folder, "manifest.sig")), { code: "ENOENT" });
  });
}

test("the AppArmor profile names the browser the package installs", async () => {
  const profile = await readFile(
    new URL("../packaging/linux/frameleaf-studio-renderer", import.meta.url),
    "utf8",
  );
  assert.match(
    profile,
    /^profile frameleaf-studio-renderer \/usr\/share\/Frameleaf\/native-runtime\/studio-renderer\/payload\/browser\/chromium-headless-shell flags=\(unconfined\) \{$/m,
  );
});
