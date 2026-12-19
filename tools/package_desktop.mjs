/** Package a factory-signed runtime into the resource path consumed by worker setup. */
import { spawn } from "node:child_process";
import { readFile } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { deliveryDirectory, verifyDeliveries } from "./deliver_runtime.mjs";
import {
  acceleratedManifest,
  acceleratedSignature,
  verifySignedAccelerated,
  verifySignedCandidate,
} from "./sign_runtime.mjs";
import {
  hasStudioRenderer,
  studioRenderer,
  verifyStudioRenderer,
} from "./studio_renderer.mjs";

const root = dirname(dirname(fileURLToPath(import.meta.url)));
export async function packageConfiguration(candidate, policy) {
  candidate = resolve(candidate);
  const { manifest } = await verifySignedCandidate(candidate, policy);
  const platform = { darwin: "macos", win32: "windows", linux: "linux" }[
    process.platform
  ];
  const architecture = { arm64: "aarch64", x64: "x86_64" }[process.arch];
  if (manifest.platform !== platform || manifest.architecture !== architecture)
    throw new Error("runtime_bundle_target_mismatch");
  const profiles = JSON.parse(
    await readFile(join(root, "runtime/profiles.json"), "utf8"),
  );
  const approvedFor = (manifest) =>
    Object.values(profiles.profiles ?? {}).filter(
    (profile) =>
      profile.provider === manifest.provider &&
      (profile.sourceRevision === manifest.sourceRevision ||
        (Array.isArray(
          profile.additionalSources?.[`${platform}-${architecture}`],
        ) &&
          profile.additionalSources[`${platform}-${architecture}`].includes(
            manifest.sourceRevision,
          ))) &&
      profile.targets?.includes(`${platform}-${architecture}`),
  );
  // The optional accelerated manifest shares the payload; the app uses it only when it is
  // signed, approved for this target and qualifies on the device.
  const accelerated = await verifySignedAccelerated(candidate, policy);
  if (accelerated && approvedFor(accelerated.manifest).length !== 1)
    throw new Error("runtime_bundle_source_unapproved");
  // FD-56: the processor manifest of an accelerated pack is the same payload, so it is built
  // from the accelerated profile's source; alone, it must be the processor profile's.
  if (
    profiles.schemaVersion !== 1 ||
    !(accelerated
      ? manifest.sourceRevision === accelerated.manifest.sourceRevision
      : approvedFor(manifest).length === 1)
  )
    throw new Error("runtime_bundle_source_unapproved");
  const extra = accelerated ? [acceleratedManifest, acceleratedSignature] : [];
  // FD-60: the signed delivery manifests of the packs the app downloads on demand (CUDA,
  // OpenVINO). Each is a few kilobytes; the packs themselves are release assets.
  for (const name of await verifyDeliveries(candidate, manifest, policy))
    extra.push(`${deliveryDirectory}/${name}`);
  // FD-107: what renders Studio exports, with a signed manifest of its own.
  const studio = await hasStudioRenderer(candidate);
  if (studio) {
    await verifyStudioRenderer(candidate, `${platform}-${architecture}`, policy);
    for (const name of ["manifest.json", "manifest.sig", "payload"])
      extra.push(`${studioRenderer}/${name}`);
  }
  if (platform === "linux") {
    // linuxdeploy rewrites ELF files under usr/lib; keep the signed runtime outside that scan.
    const files = {
      "/usr/share/Frameleaf/native-runtime/manifest.json": join(candidate, "manifest.json"),
      "/usr/share/Frameleaf/native-runtime/manifest.sig": join(candidate, "manifest.sig"),
      "/usr/share/Frameleaf/native-runtime/payload": join(candidate, "payload"),
    };
    for (const name of extra)
      files[`/usr/share/Frameleaf/native-runtime/${name}`] = join(candidate, name);
    const deb = { files };
    if (studio) {
      // Ubuntu lets a program make the browser's sandbox only with an AppArmor profile, which a
      // package can install and an AppImage cannot.
      const folder = join(root, "packaging/linux");
      deb.files = {
        ...files,
        "/usr/share/Frameleaf/apparmor/frameleaf-studio-renderer": join(folder, "frameleaf-studio-renderer"),
      };
      deb.postInstallScript = join(folder, "postinst");
      deb.postRemoveScript = join(folder, "postrm");
    }
    return { bundle: { linux: { deb, appimage: { files }, rpm: { files } } } };
  }
  return {
    bundle: {
      resources: {
        [join(candidate, "manifest.json")]: "native-runtime/manifest.json",
        [join(candidate, "manifest.sig")]: "native-runtime/manifest.sig",
        [join(candidate, "payload")]: "native-runtime/payload",
        ...Object.fromEntries(
          extra.map((name) => [join(candidate, name), `native-runtime/${name}`]),
        ),
      },
    },
  };
}

if (
  process.argv[1] &&
  resolve(process.argv[1]) === fileURLToPath(import.meta.url)
) {
  try {
    const args = process.argv.slice(2);
    if (
      args[0] !== "--runtime" ||
      !args[1] ||
      args.length > 3 ||
      (args[2] && args[2] !== "--debug")
    )
      throw new Error("usage: --runtime SIGNED_PACK [--debug]");
    const configuration = await packageConfiguration(args[1]);
    const cli = join(root, "node_modules/@tauri-apps/cli/tauri.js");
    const build = spawn(
      process.execPath,
      [
        cli,
        "build",
        "--config",
        JSON.stringify(configuration),
        ...args.slice(2),
      ],
      {
        cwd: root,
        stdio: "inherit",
        shell: false,
      },
    );
    process.exitCode = await new Promise((accept, reject) => {
      build.once("error", reject);
      build.once("exit", (code) => accept(code ?? 1));
    });
  } catch (error) {
    console.error(
      /^(runtime_|release_|usage:)/.test(error.message)
        ? error.message
        : "desktop_package_failed",
    );
    process.exitCode = 1;
  }
}
