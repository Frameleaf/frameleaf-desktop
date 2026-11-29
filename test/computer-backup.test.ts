import assert from 'node:assert/strict';
import { test } from 'node:test';
import { formatBytes, health, nextBackup, partialFolders, partialLine, protectedTotals, restoredLine, retryLine, runRow, takeoverEnded, takeoverStage, type ComputerBackupView, type Run } from '../src/computer-backup.ts';

const view = (change: Partial<ComputerBackupView>): ComputerBackupView => ({
  os: 'mac', computer: 'Mac', connected: true, connecting: null, connectingRestore: false, plan: true, enabled: true, folders: [], schedule: { every: 'day', at: 120, stopBy: 420, limitMbps: null, waitOnBattery: true, keep: 'recommended' },
  running: null, runs: [], lastSuccess: null, problem: null, partial: [], lastAttempt: null, retryAt: null, offline: false, skipped: 0, usage: null, fullDiskAccess: true, keySavedAt: null, lockedCopy: false, purge: null, restoring: null, ...change,
});

test('the page state follows the plan, set-up, the running backup and the last problem', () => {
  assert.equal(health(view({ plan: false })), 'noplan');
  assert.equal(health(view({ enabled: false })), 'off');
  assert.equal(health(view({ running: { startedAt: 0, files: 0, bytes: 0, totalFiles: 0, totalBytes: 0, storedBytes: 0 }, problem: 'x' })), 'running');
  assert.equal(health(view({ offline: true, problem: 'computer_backup_cloud_unreachable' })), 'offline');
  assert.equal(health(view({ problem: 'lease-held' })), 'warning');
  assert.equal(health(view({ problem: 'computer_backup_stopped' })), 'on', 'a stop the person asked for is not a problem');
});

test('the next daily backup is today until it has run, then tomorrow', () => {
  const schedule = view({}).schedule;
  const day = new Date(2026, 10, 18);
  const at = (hours: number) => new Date(day).setHours(hours, 0, 0, 0);
  assert.match(nextBackup(schedule, at(-20), null, at(1)), /^today at /);
  assert.match(nextBackup(schedule, at(2) + 60_000, null, at(9)), /^tomorrow at /);
  assert.equal(nextBackup(schedule, at(-20), null, at(9)), 'in a few minutes', 'a missed slot runs at the agent’s next check');
});

test('recent runs and totals read as the prototype does', () => {
  const run: Run = { at: Date.now(), kind: 'backup', ok: true, files: 26_556, bytes: 1.1 * 1024 ** 3, tookMs: 9 * 60_000, problem: null, from: null, original: null };
  assert.match(runRow(run, () => '').detail, /1\.1 GB new · 26,556 files · took 9 minutes$/);
  const failed = runRow({ ...run, ok: false, problem: 'computer_backup_cloud_unreachable' }, () => 'Frameleaf Cloud couldn’t be reached.');
  assert.equal(failed.title, 'Didn’t finish');
  assert.match(failed.detail, /couldn’t be reached\. The next backup carried on/);
  assert.equal(runRow({ ...run, kind: 'restore', files: 2, original: true }, () => '').title, 'Restored 2 files');
  assert.equal(formatBytes(62.2 * 1024 ** 3), '62.2 GB');
  const folder = { id: 'a', name: 'A', path: '/a', photos: false };
  assert.deepEqual(protectedTotals([{ ...folder, on: true, size: 10, files: 2 }, { ...folder, on: false, size: 99, files: 9 }]), { bytes: 10, files: 2, count: 1 });
});

test('a failed run says when it is tried again, unless the schedule comes first', () => {
  const day = new Date(2026, 10, 18);
  const at = (hours: number, minutes = 0) => new Date(day).setHours(hours, minutes, 0, 0);
  const { schedule } = view({});
  const line = (wait: number) => retryLine(schedule, at(9), at(9) + wait, at(9));
  assert.equal(retryLine(schedule, at(9), null, at(9)), null);
  assert.equal(line(58 * 60_000), 'Trying again in about an hour.');
  assert.equal(line(16 * 60_000), 'Trying again in about 15 minutes.');
  assert.equal(line(4 * 3_600_000), 'Trying again in about 4 hours.');
  assert.equal(line(-1), 'Trying again in a few minutes.');
  assert.equal(nextBackup(schedule, at(9), at(10), at(9)), 'in about an hour');
  const midnight = { ...schedule, at: 0 };
  assert.equal(retryLine(midnight, at(22), at(27, 30), at(23, 30)), null, 'midnight comes before the retry');
  assert.match(nextBackup(midnight, at(22), at(27, 30), at(23, 30)), /^tomorrow at /);
  const hourly = { ...schedule, every: 'hour' as const };
  assert.equal(retryLine(hourly, at(6), at(10), at(9)), null, 'a long run that failed is due at the next check');
  assert.equal(nextBackup(hourly, at(6), at(10), at(9)), 'in a few minutes');
});

test('a folder that was turned off is no longer named, and then there is nothing to warn of', () => {
  const folder = (name: string, on: boolean) => ({ id: name, name, path: `/${name}`, on, photos: false, size: null, files: null });
  const partial = [{ name: 'Archive', why: 'missing' as const }, { name: 'Documents', why: 'lost' as const }];
  const some = view({ problem: 'computer_backup_partial', partial, folders: [folder('Archive', false), folder('Documents', true)] });
  assert.deepEqual(partialFolders(some).map(({ name }) => name), ['Documents']);
  assert.equal(health(some), 'warning');
  assert.equal(health(view({ problem: 'computer_backup_partial', partial, folders: [folder('Archive', false)] })), 'on');
});

test('a backup with problems names each folder and what to do', () => {
  const say = (why: 'missing' | 'unread' | 'lost' | 'never') => partialLine[why].join('Archive');
  assert.match(say('missing'), /^Archive couldn’t be found, so the last copy was kept\. Connect its drive, or turn the folder off\. If the folder has moved for good, turn it off and on again\.$/);
  assert.match(say('lost'), /^Some files in Archive couldn’t be read and are only in earlier backups\. Earlier backups are kept until they’re backed up again\.$/);
  assert.equal(say('unread'), 'Archive couldn’t be opened, so the last copy was kept.');
  assert.equal(say('never'), 'Archive couldn’t be opened, so it isn’t in the latest backup.');
  const run: Run = { at: Date.now(), kind: 'backup', ok: false, files: 10, bytes: 1024, tookMs: 60_000, problem: 'computer_backup_partial', from: null, original: null };
  assert.equal(runRow(run, () => '').title, 'Backed up, with problems');
  assert.match(runRow(run, () => '').detail, /10 files/);
});

test('bringing another computer’s backups here carries on at the step it had reached', () => {
  const none = { asked: null, ended: null, taken: null, opened: false };
  assert.equal(takeoverStage(null, true), 'connect');
  assert.equal(takeoverStage(none, false), 'connect', 'a link made now is shown first');
  assert.equal(takeoverStage(none, true), 'choose');
  assert.equal(takeoverStage({ ...none, asked: { instanceId: 'a', name: 'Old' } }, false), 'waiting');
  assert.equal(takeoverStage({ ...none, taken: 'Old' }, false), 'key');
  assert.equal(takeoverStage({ ...none, taken: 'Old', opened: true }, false), 'folders');
  assert.equal(takeoverEnded('denied'), 'That request was turned down. Choose a computer to ask again.');
  assert.equal(takeoverEnded('expired'), 'That request was not answered in time. Choose a computer to ask again.');
  assert.equal(restoredLine({ files: 1, renamed: 0, links: 0, failed: 0 }), 'Restored 1 file.');
  assert.equal(restoredLine({ files: 2, renamed: 1, links: 2, failed: 1 }), 'Restored 2 files. 1 already there was kept and renamed with today’s date. 2 links couldn’t be made on this computer. 1 item couldn’t be put back.');
});
