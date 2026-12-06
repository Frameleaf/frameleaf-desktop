import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

/** The commit of a finished manual run of `workflow` on main in this repository; anything else is refused with `code`. */
export function validateDispatchRun(run, repository, workflow, code) {
  if (
    !run || run.status !== "completed" || run.conclusion !== "success" ||
    run.head_branch !== "main" || run.event !== "workflow_dispatch" ||
    typeof run.path !== "string" ||
    run.path.split("@")[0] !== workflow ||
    run.repository?.full_name !== repository ||
    typeof run.head_sha !== "string" || run.head_sha.length !== 40 ||
    !/^[a-f0-9]{40}$/.test(run.head_sha)
  ) throw new Error(code);
  return run.head_sha;
}

export function validateFactoryRun(run, repository) {
  return validateDispatchRun(run, repository, ".github/workflows/factory-runtime.yml", "runtime_run_untrusted");
}

const targets = {
  "macos-aarch64": { os: "macos-15", target: "macos-aarch64" },
  "macos-x86_64": { os: "macos-15-intel", target: "macos-x86_64" },
  "windows-x86_64": { os: "windows-2022", target: "windows-x86_64" },
  // Ubuntu 22.04 has glibc 2.35: what is built there also loads on Debian 12.
  "linux-x86_64": { os: "ubuntu-22.04", target: "linux-x86_64" },
  "linux-aarch64": { os: "ubuntu-22.04-arm", target: "linux-aarch64" },
};
const macos = ["macos-aarch64", "macos-x86_64"];
const linux = ["linux-x86_64", "linux-aarch64"];
// Every choice the release and factory workflows offer. Each platform can be selected alone,
// so one platform that cannot build or be signed never holds back the others.
const selections = {
  "macos-linux": [...macos, ...linux],
  all: [...macos, "windows-x86_64", ...linux],
  macos,
  linux,
  windows: ["windows-x86_64"],
  "macos-aarch64": ["macos-aarch64"],
  "macos-x86_64": ["macos-x86_64"],
  "linux-x86_64": ["linux-x86_64"],
  "linux-aarch64": ["linux-aarch64"],
};
export const releasePlatformChoices = Object.keys(selections);

export function releaseMatrix(platforms) {
  if (typeof platforms !== "string" || !Object.hasOwn(selections, platforms))
    throw new Error("release_platforms_invalid");
  return { include: selections[platforms].map((target) => ({ ...targets[target] })) };
}

export function validateReleaseTag(tag, versions) {
  const number = "(?:0|[1-9][0-9]*)";
  const identifier = `(?:${number}|[0-9A-Za-z-]*[A-Za-z-][0-9A-Za-z-]*)`;
  if (typeof tag !== "string" || !new RegExp(`^v${number}\\.${number}\\.${number}(?:-${identifier}(?:\\.${identifier})*)?$`).test(tag) || /\s/.test(tag))
    throw new Error("release_version_invalid");
  if (!versions.length || versions.some((version) => `v${version}` !== tag))
    throw new Error("release_version_mismatch");
  return tag;
}

export function updateManifest(tag, repository, signatures) {
  const version = tag.slice(1);
  validateReleaseTag(tag, [version]);
  const formats = {
    "app.tar.gz": ["darwin", "app"],
    AppImage: ["linux", "appimage"],
    deb: ["linux", "deb"],
    exe: ["windows", "nsis"],
  };
  const platforms = {};
  for (const [name, value] of Object.entries(signatures)) {
    const filename = name.startsWith(`Frameleaf_${version}_`) && name.slice(`Frameleaf_${version}_`.length);
    const match = filename && /^(aarch64|arm64|amd64|x64)(?:-setup(?:-unsigned)?)?\.(app\.tar\.gz|AppImage|deb|exe)$/.exec(filename);
    if (!match) throw new Error(`update_asset_invalid: ${name}`);
    const [, architecture, extension] = match;
    const [os, installer] = formats[extension];
    const arch = architecture === "aarch64" || architecture === "arm64" ? "aarch64" : "x86_64";
    const target = `${os}-${arch}-${installer}`;
    if (platforms[target]) throw new Error(`update_asset_duplicate: ${target}`);
    const signature = value.trim();
    if (!/^[A-Za-z0-9+/]+={0,2}$/.test(signature)) throw new Error(`update_signature_invalid: ${name}`);
    platforms[target] = {
      url: `https://github.com/${repository}/releases/download/${tag}/${name}`,
      signature,
    };
  }
  if (!Object.keys(platforms).length) throw new Error("update_assets_missing");
  return { version, platforms };
}

export function verifyUpdaterAsset(file, signature, publicKey, version) {
  const dir = mkdtempSync(join(tmpdir(), "frameleaf-updater-"));
  try {
    const signatureFile = join(dir, "signature");
    const keyFile = join(dir, "public-key");
    writeFileSync(signatureFile, Buffer.from(signature, "base64"));
    writeFileSync(keyFile, Buffer.from(publicKey, "base64"));
    let comment;
    try {
      comment = execFileSync("minisign", ["-VQ", "-m", file, "-x", signatureFile, "-p", keyFile], { encoding: "utf8" });
    } catch (cause) {
      throw new Error(`update_signature_verification_failed: ${file}`, { cause });
    }
    // Match Tauri's first version field after the artifact and trusted comment have both verified.
    if (comment.replace(/\r?\n$/, "").split("\t").find((field) => field.startsWith("version:")) !== `version:${version}`) {
      throw new Error(`update_signature_version_mismatch: ${file}`);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

// Every target Desktop can update in place. A release that omits one leaves those installs on their current version.
// Windows updates through NSIS only: it installs per user, so an update needs no administrator prompt. The MSI
// (Chocolatey's package) is never offered, and MSI installs find no entry and keep updating through Chocolatey.
export const updateFeedTargets = [
  "darwin-aarch64-app", "darwin-x86_64-app",
  "linux-aarch64-appimage", "linux-aarch64-deb", "linux-x86_64-appimage", "linux-x86_64-deb",
  "windows-x86_64-nsis",
];

/** Markdown for the workflow summary and draft notes, so an omitted platform is visible before publication. */
export function updateFeedSummary(manifest) {
  const offered = Object.keys(manifest.platforms).sort();
  const missing = updateFeedTargets.filter((target) => !manifest.platforms[target]);
  const windows = offered.some((target) => target.startsWith("windows-"));
  const lines = [`### Update feed for ${manifest.version}`, "", `\`latest.json\` offers ${manifest.version} to: ${offered.join(", ")}.`];
  if (!windows) {
    lines.push("", `**Windows was excluded from the update feed.** This release has no Windows NSIS installer, so Desktop on Windows will not be offered ${manifest.version} and stays on its installed version until a release includes them.`);
  }
  const others = windows ? missing : missing.filter((target) => !target.startsWith("windows-"));
  if (others.length) lines.push("", `Not in the update feed: ${others.join(", ")}.`);
  return lines.join("\n") + "\n";
}

/** Semantic version precedence: <0, 0 or >0, as Desktop's updater orders versions. Build metadata is not used. */
export function compareVersions(a, b) {
  const parse = (version) => {
    const [core, pre] = version.split("+")[0].split(/-(.*)/s);
    return [core.split(".").map(Number), pre === undefined ? [] : pre.split(".")];
  };
  const [[x, xPre], [y, yPre]] = [parse(a), parse(b)];
  for (let i = 0; i < 3; i++) if (x[i] !== y[i]) return x[i] - y[i];
  // A prerelease sorts before its release.
  if (!xPre.length || !yPre.length) return yPre.length - xPre.length;
  for (let i = 0; i < Math.max(xPre.length, yPre.length); i++) {
    const [p, q] = [xPre[i], yPre[i]];
    if (p === undefined) return -1;
    if (q === undefined) return 1;
    if (p === q) continue;
    const [pn, qn] = [/^\d+$/.test(p), /^\d+$/.test(q)];
    if (pn && qn) return Number(p) - Number(q);
    if (pn !== qn) return pn ? -1 : 1;
    return p < q ? -1 : 1;
  }
  return 0;
}

/**
 * The beta channel's `latest.json` after `tag` was published, or null to leave it as it is.
 * The beta feed offers the newest published release, prerelease or not, so beta installs also
 * receive every stable release. `force` puts an older release back (to withdraw a bad beta).
 */
export function betaFeedManifest(tag, published, current, force = false) {
  validateReleaseTag(tag, [published?.version]);
  if (!published.platforms || !Object.keys(published.platforms).length) throw new Error("update_assets_missing");
  if (force || !current?.version || compareVersions(published.version, current.version) > 0) return published;
  return null;
}

/** The version each file records. The lock files are included: `cargo --locked` and `npm ci` fail on a stale one. */
export function applicationVersions(root = new URL("../", import.meta.url)) {
  const read = (path) => readFileSync(new URL(path, root), "utf8");
  const lock = JSON.parse(read("package-lock.json"));
  return {
    "package.json": JSON.parse(read("package.json")).version,
    "package-lock.json": lock.version,
    "package-lock.json (root package)": lock.packages?.[""]?.version,
    "src-tauri/tauri.conf.json": JSON.parse(read("src-tauri/tauri.conf.json")).version,
    "src-tauri/Cargo.toml": read("src-tauri/Cargo.toml").match(/^version\s*=\s*"([^"]+)"/m)?.[1],
    "src-tauri/Cargo.lock": read("src-tauri/Cargo.lock").match(/^name = "frameleaf-desktop"\r?\nversion = "([^"]+)"/m)?.[1],
  };
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  console.log(validateReleaseTag(process.argv[2], Object.values(applicationVersions())));
}
