/** FD-107: one real test render with a packaged Studio renderer, started as the app starts it.
 *
 *   node tools/qualify_studio_renderer.mjs FOLDER   (the folder that holds manifest.json) */
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, dirname, join, resolve } from "node:path";

const root = resolve(process.argv[2] ?? "");
const { entryPoints } = JSON.parse(readFileSync(join(root, "manifest.json"), "utf8"));
const at = Object.fromEntries(
  Object.entries(entryPoints).map(([name, path]) => [name, join(root, "payload", path)]),
);
const windows = process.platform === "win32";
// As in the app: a short path, because Chromium makes a socket in it.
const scratch = realpathSync.native(mkdtempSync(join(windows ? tmpdir() : "/tmp", "frameleaf-")));
const system = windows
  ? {
      SystemRoot: process.env.SystemRoot,
      SystemDrive: process.env.SystemDrive,
      NODE_OPTIONS: "--preserve-symlinks --preserve-symlinks-main",
    }
  : { FRAMELEAF_STUDIO_BROWSER_GUARD: at.guard };
const script = `
import { join } from "node:path";
import { pathToFileURL } from "node:url";
const { createEngineRenderer } = await import(pathToFileURL(join(${JSON.stringify(dirname(at.worker))}, "bundled-worker-renderer.mjs")));
const signal = AbortSignal.timeout(540_000);
const renderer = await createEngineRenderer({ ffmpeg: process.env.FFMPEG_PATH, ffprobe: process.env.FFPROBE_PATH, signal });
const result = await renderer.conformance({ signal });
console.log(JSON.stringify(result));
if (!result.formats.includes("mp4-h264")) throw new Error("The test render made no H.264 MP4");
process.exit(0);
`;
try {
  const result = spawnSync(at.node, ["--input-type=module", "-"], {
    input: script,
    stdio: ["pipe", "inherit", "inherit"],
    timeout: 600_000,
    cwd: scratch,
    env: {
      ...system,
      FRAMELEAF_STUDIO_NODE: at.node,
      FRAMELEAF_STUDIO_CHROMIUM: at.browser,
      FFMPEG_PATH: at.ffmpeg,
      FFPROBE_PATH: at.ffprobe,
      HOME: scratch,
      USERPROFILE: scratch,
      TMPDIR: scratch,
      TMP: scratch,
      TEMP: scratch,
      LANG: "C",
      PATH: [
        dirname(at.ffmpeg),
        dirname(at.node),
        ...(windows ? [join(process.env.SystemRoot, "System32")] : ["/usr/bin", "/bin"]),
      ].join(delimiter),
    },
  });
  if (result.error) throw result.error;
  process.exitCode = result.status ?? 1;
} finally {
  rmSync(scratch, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 });
}
