import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { applicationVersions, releaseMatrix, releasePlatformChoices, updateFeedSummary, updateFeedTargets, updateManifest, validateReleaseTag, validateFactoryRun } from "./release_inputs.mjs";

test("release tags must match all application versions", () => {
  assert.equal(validateReleaseTag("v0.1.0", ["0.1.0", "0.1.0", "0.1.0"]), "v0.1.0");
  assert.equal(validateReleaseTag("v1.2.3-rc.1", ["1.2.3-rc.1"]), "v1.2.3-rc.1");
  for (const tag of ["main", "v0.1.0/other", "v0.1.0\n", "v01.1.0", "v0.1.0;echo", "v0.1.0-01"]) {
    assert.throws(() => validateReleaseTag(tag, [tag.slice(1)]), /release_version_invalid/);
  }
  assert.throws(() => validateReleaseTag("v0.1.0", ["0.1.0", "0.2.0"]), /release_version_mismatch/);
  assert.throws(() => validateReleaseTag("v0.1.0", []), /release_version_mismatch/);
});

test("release selections cover the supported architectures without adding Windows implicitly", () => {
  const linux = [
    { os: "ubuntu-22.04", target: "linux-x86_64" },
    { os: "ubuntu-22.04-arm", target: "linux-aarch64" },
  ];
  const macos = [
    { os: "macos-15", target: "macos-aarch64" },
    { os: "macos-15-intel", target: "macos-x86_64" },
  ];
  assert.deepEqual(releaseMatrix("macos-linux").include, [...macos, ...linux]);
  assert.deepEqual(releaseMatrix("all").include, [
    ...macos,
    { os: "windows-2022", target: "windows-x86_64" },
    ...linux,
  ]);
  assert.deepEqual(releaseMatrix("macos-aarch64").include, [macos[0]]);
  assert.deepEqual(releaseMatrix("linux").include, linux);
  assert.deepEqual(releaseMatrix("macos").include, macos);
  for (const value of ["anything", "", undefined, "toString", "__proto__"]) assert.throws(() => releaseMatrix(value), /release_platforms_invalid/);
});

// One platform that cannot build or be signed must never hold back another: each has its own choice.
test("every platform can be released and built by the factory alone", () => {
  const every = releaseMatrix("all").include;
  for (const item of every) assert.deepEqual(releaseMatrix(item.target === "windows-x86_64" ? "windows" : item.target).include, [item]);
  for (const name of ["release.yml", "factory-runtime.yml"]) {
    const workflow = readFileSync(new URL(`../.github/workflows/${name}`, import.meta.url), "utf8");
    const options = /\n      platforms:\n(?: {8}.*\n)*? {8}options: \[([^\]]+)\]\n/.exec(workflow)?.[1].split(", ");
    assert.deepEqual(options, releasePlatformChoices, name);
  }
});

test("the release tag is checked against the lock files too", () => {
  const versions = applicationVersions();
  assert.deepEqual(Object.keys(versions), ["package.json", "package-lock.json", "package-lock.json (root package)",
    "src-tauri/tauri.conf.json", "src-tauri/Cargo.toml", "src-tauri/Cargo.lock"]);
  assert.deepEqual([...new Set(Object.values(versions))], [versions["package.json"]]);
  assert.match(versions["package.json"], /^\d+\.\d+\.\d+/);
});

// Windows joins a release only when someone selects it (docs/releases.md).
test("the release workflow defaults to the platforms that can be signed today", () => {
  const workflow = readFileSync(new URL("../.github/workflows/release.yml", import.meta.url), "utf8");
  const input = /\n      platforms:\n(?: {8}.*\n)*? {8}default: (\S+)\n {8}options: \[([^\]]+)\]\n/.exec(workflow);
  assert.ok(input, "release.yml must declare the platforms choice");
  const [, selected, options] = input;
  assert.equal(selected, "macos-linux");
  assert.deepEqual(releaseMatrix(selected).include.map(({ target }) => target),
    ["macos-aarch64", "macos-x86_64", "linux-x86_64", "linux-aarch64"]);
  for (const option of options.split(", ")) assert.doesNotThrow(() => releaseMatrix(option));
  assert.ok(options.split(", ").includes(selected));
  // The staging job must report what the default leaves out, in both the run summary and the draft notes:
  // tools/release_draft.mjs writes both from the merged manifest (tools/test_release_draft.mjs).
  assert.match(workflow, /cat "\$RUNNER_TEMP\/draft\/summary\.md" >> "\$GITHUB_STEP_SUMMARY"/);
  assert.match(workflow, /--notes-file "\$draft\/notes\.md"/);
});

test("the release summary says plainly when Windows is left out of the update feed", () => {
  const signature = "c2lnbmF0dXJl";
  const defaults = {
    "Frameleaf_1.2.3_aarch64.app.tar.gz": signature,
    "Frameleaf_1.2.3_x64.app.tar.gz": signature,
    "Frameleaf_1.2.3_amd64.AppImage": signature,
    "Frameleaf_1.2.3_amd64.deb": signature,
    "Frameleaf_1.2.3_aarch64.AppImage": signature,
    "Frameleaf_1.2.3_arm64.deb": signature,
  };
  const withoutWindows = updateFeedSummary(updateManifest("v1.2.3", "Frameleaf/frameleaf-desktop", defaults));
  assert.match(withoutWindows, /^### Update feed for 1\.2\.3\n/);
  assert.match(withoutWindows, /\*\*Windows was excluded from the update feed\.\*\* This release has no Windows NSIS installer, so Desktop on Windows will not be offered 1\.2\.3/);
  assert.doesNotMatch(withoutWindows, /Not in the update feed/);

  const all = updateFeedSummary(updateManifest("v1.2.3", "Frameleaf/frameleaf-desktop", {
    ...defaults,
    "Frameleaf_1.2.3_x64-setup-unsigned.exe": signature,
  }));
  assert.doesNotMatch(all, /excluded|Not in the update feed/);
  assert.match(all, /linux-x86_64-deb, windows-x86_64-nsis\./);

  const appleSilicon = updateFeedSummary(updateManifest("v1.2.3", "Frameleaf/frameleaf-desktop", {
    "Frameleaf_1.2.3_aarch64.app.tar.gz": signature,
  }));
  assert.match(appleSilicon, /Windows was excluded from the update feed/);
  assert.match(appleSilicon, /\nNot in the update feed: darwin-x86_64-app, linux-aarch64-appimage, linux-aarch64-deb, linux-x86_64-appimage, linux-x86_64-deb\.\n$/);
});

test("the published NSIS installer updates Windows and the published MSI never enters the feed", () => {
  const signature = "c2lnbmF0dXJl";
  const manifest = updateManifest("v1.2.3", "Frameleaf/frameleaf-desktop", { "Frameleaf_1.2.3_x64-setup-unsigned.exe": signature });
  assert.deepEqual(manifest.platforms, { "windows-x86_64-nsis": {
    url: "https://github.com/Frameleaf/frameleaf-desktop/releases/download/v1.2.3/Frameleaf_1.2.3_x64-setup-unsigned.exe",
    signature,
  } });
  for (const name of ["Frameleaf_1.2.3_x64_en-US-unsigned.msi", "Frameleaf_1.2.3_x64_en-US.msi"])
    assert.throws(() => updateManifest("v1.2.3", "Frameleaf/frameleaf-desktop", { [name]: signature }), /update_asset_invalid/);
  assert.ok(!updateFeedTargets.includes("windows-x86_64-msi"));
});

// Runtime consumers must reject artifacts from other workflows or untrusted refs.
test("private installer inputs require a successful main factory dispatch", () => {
  const run = { status: "completed", conclusion: "success", head_branch: "main",
    event: "workflow_dispatch", path: ".github/workflows/factory-runtime.yml@main",
    head_sha: "a".repeat(40), repository: { full_name: "Frameleaf/frameleaf-desktop" } };
  for (const path of [".github/workflows/factory-runtime.yml", ".github/workflows/factory-runtime.yml@main",
    ".github/workflows/factory-runtime.yml@refs/heads/main"]) {
    assert.equal(validateFactoryRun({ ...run, path }, "Frameleaf/frameleaf-desktop"), run.head_sha);
  }
  for (const changed of [null, {}, { ...run, status: "in_progress" },
    { ...run, conclusion: "failure" }, { ...run, head_branch: "other" },
    { ...run, event: "pull_request_target" }, { ...run, event: "pull_request" },
    { ...run, path: ".github/workflows/desktop.yml" },
    { ...run, path: ".github/workflows/desktop.yml@main" }, { ...run, path: null },
    { ...run, repository: { full_name: "attacker/fork" } },
    { ...run, repository: null }, { ...run, head_sha: "main" },
    { ...run, head_sha: "A".repeat(40) }, { ...run, head_sha: "a".repeat(40) + "\n" }]) {
    assert.throws(() => validateFactoryRun(changed, "Frameleaf/frameleaf-desktop"), /runtime_run_untrusted/);
  }
});

test("factory Windows selection builds one native target without changing the full matrix", () => {
  assert.deepEqual(releaseMatrix("windows"), { include: [
    { os: "windows-2022", target: "windows-x86_64" },
  ] });
});

test("update manifests match each installed package format to its signed asset", async () => {
  const { updateManifest } = await import("./release_inputs.mjs");
  const signature = "c2lnbmF0dXJl";
  const files = {
    "Frameleaf_1.2.3_aarch64.app.tar.gz": signature,
    "Frameleaf_1.2.3_amd64.AppImage": signature,
    "Frameleaf_1.2.3_amd64.deb": signature,
    "Frameleaf_1.2.3_x64-setup.exe": signature,
  };
  const manifest = updateManifest("v1.2.3", "Frameleaf/frameleaf-desktop", files);
  assert.equal(manifest.version, "1.2.3");
  assert.deepEqual(Object.keys(manifest.platforms).sort(), [
    "darwin-aarch64-app", "linux-x86_64-appimage", "linux-x86_64-deb", "windows-x86_64-nsis",
  ]);
  assert.deepEqual(manifest.platforms["windows-x86_64-nsis"], {
    url: "https://github.com/Frameleaf/frameleaf-desktop/releases/download/v1.2.3/Frameleaf_1.2.3_x64-setup.exe",
    signature,
  });
  assert.throws(() => updateManifest("v1.2.3", "Frameleaf/frameleaf-desktop", {}), /update_assets_missing/);
  assert.throws(() => updateManifest("v1.2.3", "Frameleaf/frameleaf-desktop", {
    "Frameleaf_1.2.3_amd64.deb": "",
  }), /update_signature_invalid/);
});

test("updater verification requires the embedded key, exact bytes and release version", {
  skip: spawnSync("minisign", ["-v"]).error?.code === "ENOENT" && "minisign is unavailable",
}, async () => {
  const { verifyUpdaterAsset } = await import("./release_inputs.mjs");
  const dir = mkdtempSync(join(tmpdir(), "frameleaf-updater-test-"));
  try {
    const asset = join(dir, "desktop.deb");
    const pubkey = join(dir, "public");
    const secret = join(dir, "secret");
    const otherPubkey = join(dir, "other-public");
    const otherSecret = join(dir, "other-secret");
    execFileSync("minisign", ["-GW", "-p", pubkey, "-s", secret]);
    execFileSync("minisign", ["-GW", "-p", otherPubkey, "-s", otherSecret]);
    writeFileSync(asset, "signed package fixture");
    const signaturePath = join(dir, "signature");
    execFileSync("minisign", ["-S", "-s", secret, "-m", asset, "-x", signaturePath, "-t", "timestamp:0\tfile:desktop.deb\tversion:1.2.3"]);
    const signature = readFileSync(signaturePath).toString("base64");
    const trusted = readFileSync(pubkey).toString("base64");
    const other = readFileSync(otherPubkey).toString("base64");

    assert.doesNotThrow(() => verifyUpdaterAsset(asset, signature, trusted, "1.2.3"));
    assert.throws(() => verifyUpdaterAsset(asset, signature, trusted, "1.2.4"), /update_signature_version_mismatch/);
    assert.throws(() => verifyUpdaterAsset(asset, signature, other, "1.2.3"), /update_signature_verification_failed/);
    const editedComment = Buffer.from(readFileSync(signaturePath, "utf8").replace("version:1.2.3", "version:1.2.4")).toString("base64");
    assert.throws(() => verifyUpdaterAsset(asset, editedComment, trusted, "1.2.4"), /update_signature_verification_failed/);
    writeFileSync(asset, "changed package fixture");
    assert.throws(() => verifyUpdaterAsset(asset, signature, trusted, "1.2.3"), /update_signature_verification_failed/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("versions order as the updater orders them", async () => {
  const { compareVersions } = await import("./release_inputs.mjs");
  const ordered = ["1.3.3", "1.4.0-beta.1", "1.4.0-beta.2", "1.4.0-beta.10", "1.4.0-rc.1", "1.4.0", "1.4.1", "1.10.0"];
  for (let i = 0; i < ordered.length - 1; i++) {
    assert.ok(compareVersions(ordered[i], ordered[i + 1]) < 0, `${ordered[i]} < ${ordered[i + 1]}`);
    assert.ok(compareVersions(ordered[i + 1], ordered[i]) > 0, `${ordered[i + 1]} > ${ordered[i]}`);
  }
  assert.equal(compareVersions("1.4.0", "1.4.0"), 0);
  assert.ok(compareVersions("1.4.0-1", "1.4.0-alpha") < 0);
});

test("the beta feed only moves forward unless forced", async () => {
  const { betaFeedManifest } = await import("./release_inputs.mjs");
  const feed = (version) => ({ version, platforms: { "darwin-aarch64-app": { url: "u", signature: "s" } } });
  assert.deepEqual(betaFeedManifest("v1.4.0", feed("1.4.0"), null), feed("1.4.0"));
  assert.deepEqual(betaFeedManifest("v1.4.0", feed("1.4.0"), feed("1.4.0-beta.2")), feed("1.4.0"));
  assert.deepEqual(betaFeedManifest("v1.5.0-beta.1", feed("1.5.0-beta.1"), feed("1.4.0")), feed("1.5.0-beta.1"));
  // A stable hotfix on an older line does not take newer betas away.
  assert.equal(betaFeedManifest("v1.4.1", feed("1.4.1"), feed("1.5.0-beta.1")), null);
  assert.equal(betaFeedManifest("v1.4.0", feed("1.4.0"), feed("1.4.0")), null);
  assert.deepEqual(betaFeedManifest("v1.4.1", feed("1.4.1"), feed("1.5.0-beta.1"), true), feed("1.4.1"));
  assert.throws(() => betaFeedManifest("v1.4.0", feed("1.4.1"), null), /release_version_mismatch/);
  assert.throws(() => betaFeedManifest("v1.4.0", { version: "1.4.0", platforms: {} }, null), /update_assets_missing/);
  assert.throws(() => betaFeedManifest("beta", feed("1.4.0"), null), /release_version_invalid/);
});
