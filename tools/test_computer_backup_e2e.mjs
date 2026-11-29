// FD-77: Computer backup end to end, against the local Cloud and S3 stand-ins (never a live system).
// Starts tools/computer_backup_stand_in.mjs, then runs the Rust test that links, backs up, browses and
// restores through it, and the one that brings them to a new computer. `node tools/test_computer_backup_e2e.mjs`; it is not part of `npm test` because
// it builds the desktop crate.
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { standIn } from './computer_backup_stand_in.mjs';

const root = fileURLToPath(new URL('..', import.meta.url));
const running = await standIn();
// Asynchronous, so the stand-in in this process keeps answering while the test runs.
const run = (test, running) => new Promise((resolve) => {
  const child = spawn('cargo', ['test', '--manifest-path', 'src-tauri/Cargo.toml', '--lib', test, '--', '--ignored', '--nocapture'], {
    cwd: root, stdio: 'inherit', env: { ...process.env, FRAMELEAF_CLOUD_URL: running.cloud },
  });
  child.once('close', resolve);
});
const result = await run('computer_backup::tests::end_to_end', running);
const routes = [...new Set(running.state.log)].sort();
console.log(`stand-in saw ${running.state.log.length} Cloud requests on ${routes.length} routes; ${running.objects.size} stored objects`);
// The latest report of each run: every one ended, and those that stored a backup named it.
const ended = [...new Map(running.state.runs.map((run) => [run.runId, run])).values()];
const reported = ended.some((run) => run.status === 'partial') && ended.some((run) => run.status === 'succeeded')
  && ended.every((run) => run.status !== 'running' && (run.manifestKey !== null) === ['partial', 'succeeded'].includes(run.status));
if (!reported) console.error('Cloud was not told how every run ended', ended);
await running.close();
const replaced = await standIn();
const takeover = await run('computer_backup_takeover::tests::end_to_end', replaced);
await replaced.close();
process.exit((result ?? 1) || (takeover ?? 1) || (reported ? 0 : 1));
