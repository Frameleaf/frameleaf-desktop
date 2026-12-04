import assert from 'node:assert/strict';
import { mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { enabled, withBrowser } from './ui_test_support.mjs';

// FD-77: the Computer backup page in every state the owner approved (frameleaf-prototype PR 78,
// notes/desktop-backup/screens), on macOS and Windows, light and dark, against synthetic IPC. With
// FRAMELEAF_TEST_OUTPUT set, each state is saved there under the prototype capture's name.
// Run it with `npm run test:ui`.
if (!enabled) process.exit(0);
const output = process.env.FRAMELEAF_TEST_OUTPUT;
if (output) mkdirSync(output, { recursive: true });

const GB = 1024 ** 3;
const at = (daysAgo, hour, minute = 0) => {
  const date = new Date();
  date.setDate(date.getDate() - daysAgo);
  date.setHours(hour, minute, 0, 0);
  return date.getTime();
};
function sample(os, change = {}) {
  const home = os === 'windows' ? 'C:\\Users\\Taylor\\' : '/Users/taylor/';
  const folder = (id, name, size, files, on, photos = false) => ({ id, name, path: `${home}${name}`, size, files, on, photos });
  return {
    os, computer: os === 'windows' ? 'Taylor’s Surface' : 'Taylor’s MacBook Pro', connected: true, connecting: null, connectingRestore: false, plan: true, enabled: true,
    folders: [
      folder('documents', 'Documents', 38.2 * GB, 21_840, true), folder('desktop', 'Desktop', 6.1 * GB, 1_204, true), folder('downloads', 'Downloads', 17.9 * GB, 3_512, true),
      { ...folder('pictures', os === 'windows' ? 'Pictures' : 'Photos Library', 212 * GB, 48_310, false, true), path: os === 'windows' ? `${home}Pictures` : `${home}Pictures/Photos Library.photoslibrary` },
    ],
    schedule: { every: 'day', at: 120, stopBy: 420, limitMbps: null, waitOnBattery: true, keep: 'recommended' },
    running: null,
    runs: [
      { at: at(0, 2, 14), kind: 'backup', ok: true, files: 26_556, bytes: 1.1 * GB, tookMs: 9 * 60_000, problem: null, from: null, original: null },
      { at: at(1, 2, 12), kind: 'backup', ok: true, files: 26_410, bytes: 220 * 1024 ** 2, tookMs: 3 * 60_000, problem: null, from: null, original: null },
      { at: at(2, 9, 40), kind: 'restore', ok: true, files: 2, bytes: 1000, tookMs: 1000, problem: null, from: new Date(at(4, 2, 10)).toISOString(), original: true },
      { at: at(3, 2, 30), kind: 'backup', ok: false, files: 0, bytes: 0, tookMs: 60_000, problem: 'computer_backup_cloud_unreachable', from: null, original: null },
    ],
    lastSuccess: at(0, 2, 14), problem: null, partial: [], lastAttempt: at(0, 6), retryAt: null, offline: false, skipped: 0, usage: [51.6 * GB, 413 * GB, 1024 ** 4], fullDiskAccess: true,
    keySavedAt: new Date(at(3, 10)).toISOString(), lockedCopy: false, purge: null, restoring: null, ...change,
  };
}
const DOCUMENTS = [
  { name: 'Household', folder: true, size: 0, changed: 0, files: 3 }, { name: 'Receipts', folder: true, size: 0, changed: 0, files: 12 },
  { name: 'School', folder: true, size: 0, changed: 0, files: 40 }, { name: 'House insurance.pdf', folder: false, size: 2.4 * 1024 ** 2, changed: at(40, 10, 5), files: null },
  { name: 'Passwords export.kdbx', folder: false, size: 310 * 1024, changed: at(1, 21, 30), files: null }, { name: 'Tax 2025.xlsx', folder: false, size: 84 * 1024, changed: at(3, 15, 42), files: null },
];
const off = { enabled: false, connected: false, lastSuccess: null, runs: [], usage: null, keySavedAt: null };
const none = { asked: null, ended: null, taken: null, opened: false };
const STATES = [
  ['01-off', off], ['02-off-no-plan', { ...off, connected: true, plan: false }],
  ['03-setup-1-connect', off, 'setup1'], ['04-setup-1-waiting', { ...off, connecting: 'KMQD-7T2P' }, 'setup1'],
  ['05-setup-2-folders', { ...off, connected: true }, 'setup2'], ['06-setup-2-folders-full-disk-access', { ...off, connected: true, fullDiskAccess: false }, 'setup2', 'mac'],
  ['07-setup-2-folders-windows', { ...off, connected: true }, 'setup2', 'windows'],
  ['08-setup-3-key', { ...off, connected: true }, 'setup3'], ['09-setup-4-schedule', { ...off, connected: true }, 'setup4'],
  ['10-overview', {}], ['11-overview-running', { running: { startedAt: Date.now() - 4 * 60_000, files: 9000, bytes: 1.2 * GB, totalFiles: 26_556, totalBytes: 2.9 * GB, storedBytes: 0.4 * GB } }],
  ['12-overview-warning', { problem: 'computer_backup_cloud_unreachable' }], ['13-overview-offline', { offline: true, problem: 'computer_backup_cloud_unreachable' }],
  // The run failed just now and the schedule is hours away, so the retry comes first at any time of day.
  ['22-overview-failed-retry', { problem: 'computer_backup_storage_failed', retryAt: Date.now() + 58 * 60_000, lastAttempt: Date.now() - 60_000,
    schedule: { every: 'day', at: (new Date().getHours() * 60 + new Date().getMinutes() + 240) % 1440, stopBy: 420, limitMbps: null, waitOnBattery: true, keep: 'recommended' } }],
  ['23-overview-partial', { problem: 'computer_backup_partial', folders: [['archive', 'Archive', 412 * GB, 9_120], ['documents', 'Documents', 38.2 * GB, 21_840], ['desktop', 'Desktop', 6.1 * GB, 1_204], ['downloads', 'Downloads', null, null]].map(([id, name, size, files]) => ({ id, name, path: `/Users/taylor/${name}`, size, files, on: true, photos: false })), partial: [{ name: 'Archive', why: 'missing' }, { name: 'Documents', why: 'lost' }, { name: 'Desktop', why: 'unread' }, { name: 'Downloads', why: 'never' }], runs: [{ at: at(0, 2, 14), kind: 'backup', ok: false, files: 26_556, bytes: 1.1 * GB, tookMs: 9 * 60_000, problem: 'computer_backup_partial', from: null, original: null }] }],
  ['14-folders', {}, 'Folders'], ['15-schedule', {}, 'Schedule'], ['16-restore', {}, 'Restore'], ['17-restore-where', {}, 'Restore+'],
  ['18-recovery-key', {}, 'Recovery key'], ['19-settings', {}, 'Settings'], ['20-settings-delete', {}, 'Settings+'],
  // FL-1868: bringing another computer's backups here, as approved on FL-1868.
  ['31-restore-off', off], ['32-restore-connect', off, 'bring'], ['32-restore-connected', { ...off, connected: false }, 'bring+'],
  ['33-restore-choose', { ...off, connected: true, restoring: none }, 'bring'], ['33-restore-turned-down', { ...off, connected: true, restoring: { ...none, ended: 'denied' } }, 'bring'],
  ['34-restore-waiting', { ...off, connected: true, restoring: { ...none, asked: { instanceId: 'a', name: 'Taylor’s MacBook Pro' } } }, 'bring'],
  ['35-restore-key', { ...off, connected: true, restoring: { ...none, taken: 'Taylor’s MacBook Pro' } }, 'bring'],
  ['36-restore-folders', { ...off, connected: true, restoring: { ...none, taken: 'Taylor’s MacBook Pro', opened: true } }, 'bring'],
  ['36-restore-files', { ...off, connected: true, restoring: { ...none, taken: 'Taylor’s MacBook Pro', opened: true } }, 'bring-files'],
  ['37-restore-carry-on', { ...off, connected: true, restoring: { ...none, taken: 'Taylor’s MacBook Pro', opened: true } }, 'bring-done'],
  ['21-settings-deleted-held', { purge: new Date(Date.now() + 30 * 86_400_000).toISOString() }, 'Settings'],
];

await withBrowser(async ({ browser, origin }) => {
  let shots = 0;
  for (const [name, change, how = '', only] of STATES) {
    for (const os of only ? [only] : ['mac', 'windows']) {
      for (const scheme of ['light', 'dark']) {
        const context = await browser.newContext({
          viewport: { width: 1100, height: 760 }, deviceScaleFactor: 2, colorScheme: scheme,
          userAgent: os === 'windows' ? 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)' : 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)',
        });
        const page = await context.newPage();
        const errors = [];
        const calls = [];
        let view = sample(os, change);
        page.on('pageerror', error => errors.push(error.message));
        await page.exposeFunction('backupInvoke', (command, args) => {
          calls.push(command);
          if (command === 'plugin:event|listen') return 1;
          if (['discover_camera_folders', 'photo_import_history'].includes(command)) return [];
          if (command === 'local_host_status') return { backgroundActive: false };
          if (command === 'restore_connection') return { navigationScope: 'scope-a', server: 'https://home-server.local', name: 'Taylor', mode: 'client', state: 'ready', features: { worker: false, workerSession: false, enrollment: true, nativeHost: false, sources: false } };
          if (command === 'server_summary') return { me: { isAdmin: true } };
          if (command === 'computer_backup_status') return view;
          if (command === 'computer_backup_connect') { view = { ...view, connecting: 'KMQD-7T2P', connectingRestore: args.restore === true }; return 'KMQD-7T2P'; }
          if (command === 'computer_backup_connect_poll') return 'pending';
          if (command === 'computer_backup_takeover_begin') return view.restoring ? 'go' : 'connect';
          if (command === 'computer_backup_takeover_machines') return [{ instanceId: 'a', name: 'Taylor’s MacBook Pro', lastBackupAt: new Date(at(0, 2, 14)).toISOString() }, { instanceId: 'b', name: 'Taylor’s Surface', lastBackupAt: new Date(at(9, 2, 3)).toISOString() }];
          if (command === 'computer_backup_takeover_folders') return [['Documents', 38.2 * GB], ['Desktop', 6.1 * GB], ['Archive', 412 * GB]].map(([name, size]) => ({ name, size, files: 10, path: name === 'Archive' ? null : `${os === 'windows' ? 'C:\\Users\\Taylor\\' : '/Users/taylor/'}${name}` }));
          if (command === 'computer_backup_takeover_restore') { assert.deepEqual(args.names, ['Documents', 'Desktop']); return { files: 23_044, bytes: 1, renamed: 0, links: 2, failed: 0 }; }
          if (command === 'computer_backup_setup_key') return 'FLRK-FGF9-M85J-PDHY-1RJF-9KZF-WRT8-7HYR-KYX2-0C4E-PQ8M-ZT3B-77AA';
          if (command === 'computer_backup_backups') return [0, 1, 2, 3, 7, 14, 30].map((days, index) => ({ key: `s/${String(30 - index).padStart(12, '0')}-a`, time: new Date(at(days, 2, 14)).toISOString(), files: 26_000, bytes: 62 * GB }));
          if (command === 'computer_backup_browse') return args.path.length ? DOCUMENTS : ['Desktop', 'Documents', 'Downloads'].map(n => ({ name: n, folder: true, size: 0, changed: 0, files: 1 }));
          return null;
        });
        await page.addInitScript(() => {
          globalThis.isTauri = true;
          globalThis.__TAURI_EVENT_PLUGIN_INTERNALS__ = { unregisterListener: () => {} };
          globalThis.__TAURI_INTERNALS__ = { invoke: (...args) => globalThis.backupInvoke(...args), transformCallback: () => 1 };
        });
        await page.goto(origin);
        const sidebar = page.getByRole('navigation', { name: 'Sidebar' });
        await sidebar.getByRole('button', { name: 'Computer backup' }).click();
        await page.getByRole('heading', { name: 'Computer backup', exact: true }).waitFor();
        assert.ok(await sidebar.getByRole('button', { name: 'Recovery points' }).isVisible(), 'Server › Backups shows as Recovery points');
        const button = (label) => page.getByRole('button', { name: label, exact: true });
        if (how.startsWith('setup')) {
          await button('Set up Computer backup…').click();
          const step = Number(how.slice(5));
          if (step >= 3) { await button('Continue').click(); await page.getByText('FLRK-FGF9').waitFor(); }
          if (step >= 4) { await page.getByRole('checkbox').check(); await button('Continue').click(); await page.getByText('When to back up').waitFor(); }
        } else if (how.startsWith('bring')) {
          await button('Restore…').click();
          if (how === 'bring+') {
            await button('Continue in browser…').click();
            await page.getByText('Check the code matches: KMQD-7T2P').waitFor();
            view = { ...view, connecting: null, connectingRestore: false, connected: true, restoring: none };
            await page.getByText('Connected to Frameleaf Cloud').waitFor();
          }
          if (how === 'bring-files' || how === 'bring-done') await page.getByText('412 GB').waitFor();
          if (how === 'bring-files') { await button('Choose individual files').click(); await page.getByText('Back', { exact: true }).waitFor(); }
          if (how === 'bring-done') { await button('Restore 44.3 GB').click(); await page.getByText('Carry on backing up').waitFor(); }
        } else if (how) {
          await page.getByRole('tab', { name: how.replace('+', '') }).click();
          if (how === 'Restore' || how === 'Restore+') {
            await page.getByRole('button', { name: 'Open Documents' }).click();
            await page.getByText('Tax 2025.xlsx').waitFor();
            await page.getByRole('checkbox', { name: 'Select Receipts' }).check();
            await page.getByRole('checkbox', { name: 'Select Tax 2025.xlsx' }).check();
            assert.equal(await page.getByText('2 selected').count(), 1);
          }
          if (how === 'Restore+') await button('Restore…').click();
          if (how === 'Settings+') await button('Delete backups…').click();
        }
        await page.waitForTimeout(350);
        // What each state must say, whatever it looks like.
        const expect = {
          '01-off': 'Set up Computer backup…', '02-off-no-plan': 'Not on this account', '03-setup-1-connect': 'Continue in browser…',
          '04-setup-1-waiting': 'Check the code matches: KMQD-7T2P', '05-setup-2-folders': 'Left out', '06-setup-2-folders-full-disk-access': 'Full Disk Access',
          '07-setup-2-folders-windows': 'Windows snapshot', '08-setup-3-key': 'Download recovery kit…', '09-setup-4-schedule': 'Wait while on battery',
          '10-overview': 'Last backup Today', '11-overview-running': 'Backing up · 41%', '12-overview-warning': 'The last backup didn’t finish',
          '13-overview-offline': 'This computer is offline', '14-folders': 'Folders to back up', '15-schedule': 'Keep earlier versions for',
          '16-restore': 'As it was on', '17-restore-where': 'Where should they go?', '18-recovery-key': 'Show the recovery key',
          '19-settings': 'Delete this computer’s backups', '20-settings-delete': 'Keep my backups calls it off', '21-settings-deleted-held': 'stay restorable for 30 more days',
          '31-restore-off': 'Restore from a backup you already have', '32-restore-connect': 'Continue in browser…', '32-restore-connected': 'is added to your Frameleaf account as its own computer',
          '33-restore-choose': 'The old computer stops backing up when you approve', '33-restore-turned-down': 'That request was turned down', '34-restore-waiting': 'Only you can approve this',
          '35-restore-key': 'Enter that computer’s recovery key', '36-restore-folders': 'Restore 44.3 GB', '36-restore-files': 'Nothing selected', '37-restore-carry-on': '2 links couldn’t be made',
          '22-overview-failed-retry': 'Trying again in about an hour.', '23-overview-partial': 'couldn’t be found, so the last copy was kept',
        }[name];
        assert.ok(await page.getByText(expect, { exact: false }).first().isVisible(), `${name} (${os}, ${scheme}) shows “${expect}”`);
        if (name === '05-setup-2-folders') assert.equal(await page.getByRole('switch', { name: 'Back up Photos Library' }).count() + await page.getByRole('switch', { name: 'Back up Pictures' }).count(), 0, 'the photo library starts left out');
        assert.deepEqual(errors, [], `${name}: no page errors`);
        if (output) await page.screenshot({ path: join(output, `${name}-${os === 'windows' && !name.includes('windows') ? 'windows-' : ''}${scheme}.png`) });
        shots += 1;
        await context.close();
      }
    }
  }
  console.log(`Computer backup UI: ${shots} states checked`);
});
