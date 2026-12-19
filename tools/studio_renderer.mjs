/** FD-107: the Studio renderer an installer carries beside its AI runtime, signed by the same release
 * key. tools/build_studio_renderer.py assembles it; src-tauri/src/studio_renderer.rs reads it. */
import { createPrivateKey, createPublicKey, sign, verify } from "node:crypto";
import { lstat, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { boundedFile, releasePolicy, verifyPayload } from "./sign_runtime.mjs";

/** The folder in the signed pack, and in the installed app's `native-runtime`. */
export const studioRenderer = "studio-renderer";
const limit = 8 * 1024 * 1024;
const fail = (code) => {
  throw new Error(code);
};
const publicKey = (hex) =>
  createPublicKey({
    key: Buffer.concat([
      Buffer.from("302a300506032b6570032100", "hex"),
      Buffer.from(hex, "hex"),
    ]),
    format: "der",
    type: "spki",
  });

async function checked(folder, target) {
  const raw = await boundedFile(join(folder, "manifest.json"), limit);
  const manifest = JSON.parse(raw);
  const points = manifest.entryPoints ?? {};
  const wanted = ["worker", "node", "browser", "ffmpeg", "ffprobe"];
  if (manifest.platform !== "windows") wanted.push("guard");
  if (
    manifest.schemaVersion !== 1 ||
    manifest.component !== studioRenderer ||
    `${manifest.platform}-${manifest.architecture}` !== target ||
    !/^[a-f0-9]{40}$/.test(manifest.sourceRevision) ||
    !/^[a-f0-9]{40}$/.test(manifest.studioEngine) ||
    !manifest.files ||
    Object.keys(points).sort().join() !== wanted.sort().join() ||
    !Object.values(points).every((name) => Object.hasOwn(manifest.files, name))
  )
    fail("runtime_studio_manifest_invalid");
  await verifyPayload(join(folder, "payload"), manifest.files);
  return { raw, manifest };
}

/** Whether this pack has a renderer: a target without one ships, and offers no exports. */
export async function hasStudioRenderer(candidate) {
  return lstat(join(candidate, studioRenderer)).then(
    () => true,
    (error) => (error.code === "ENOENT" ? false : Promise.reject(error)),
  );
}

export async function signStudioRenderer(candidate, target, privatePem, policy) {
  const folder = join(candidate, studioRenderer);
  const key = createPrivateKey(privatePem);
  const hex = createPublicKey(key)
    .export({ format: "der", type: "spki" })
    .subarray(-32)
    .toString("hex");
  const trust = await releasePolicy(policy);
  if (!trust.keys.some(({ publicKeyHex }) => publicKeyHex === hex))
    fail("release_key_untrusted");
  const { raw, manifest } = await checked(folder, target);
  await writeFile(join(folder, "manifest.sig"), sign(null, raw, key), {
    flag: "wx",
  });
  return { studioEngine: manifest.studioEngine };
}

/** Every byte against the signed list: done when an installer is made and checked, not at launch. */
export async function verifyStudioRenderer(candidate, target, policy) {
  const folder = join(candidate, studioRenderer);
  const trust = await releasePolicy(policy);
  const signature = await boundedFile(join(folder, "manifest.sig"), 64);
  const raw = await boundedFile(join(folder, "manifest.json"), limit);
  if (
    signature.length !== 64 ||
    !trust.keys.some(({ publicKeyHex }) =>
      verify(null, raw, publicKey(publicKeyHex), signature),
    )
  )
    fail("runtime_signature_invalid");
  return (await checked(folder, target)).manifest;
}
