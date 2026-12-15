import assert from 'node:assert/strict';
import { test } from 'node:test';
import { readFileSync } from 'node:fs';
import { availablePage, shortcutPage } from '../src/navigation.ts';

const read = (path: string) => readFileSync(new URL(`../${path}`, import.meta.url), 'utf8');

test('Preferences is available to all accounts without shifting 1-9 shortcuts', () => {
  assert.equal(availablePage('preferences', false), 'preferences');
  assert.equal(availablePage('preferences', true), 'preferences');
  const base = { metaKey: true, ctrlKey: false, shiftKey: false, altKey: false };
  assert.equal(shortcutPage({ ...base, key: '1' }, true), 'overview');
  assert.equal(shortcutPage({ ...base, key: '2' }, true), 'folders');
  assert.equal(shortcutPage({ ...base, key: '3' }, true), 'offline');
  assert.equal(shortcutPage({ ...base, key: '9' }, true), 'backups');
});

test('every page toolbar carries a native window drag region', () => {
  const files = [
    'src/pages/Overview.svelte',
    'src/pages/ComputerBackup.svelte',
    'src/pages/Preferences.svelte',
    'src/pages/Cloud.svelte',
    'src/pages/Wallet.svelte',
    'src/pages/Remote.svelte',
    'src/pages/KeepOffline.svelte',
    'src/pages/Catalogs.svelte',
    'src/FoldersToBackUp.svelte',
    'src/PhotoSources.svelte',
    'src/ManagerPanel.svelte',
    'src/OfflinePhotos.svelte',
  ];
  for (const file of files) {
    assert.match(read(file), /<header class="toolbar"[^>]*data-tauri-drag-region/, `${file} toolbar must be draggable`);
  }
});

test('the menubar popover capability permits every command Popover.svelte invokes', () => {
  const cap = JSON.parse(read('src-tauri/capabilities/popover.json')) as { windows: string[]; permissions: string[] };
  assert.deepEqual(cap.windows, ['popover']);
  const source = read('src/Popover.svelte');
  const invoked = [...source.matchAll(/invoke(?:<[^>]*>)?\(\s*'([a-z0-9_]+)'/g)].map(m => m[1]!);
  assert.ok(invoked.length >= 5, 'Popover.svelte should invoke native commands');
  for (const cmd of invoked) {
    const perm = `allow-${cmd.replaceAll('_', '-')}`;
    assert.ok(cap.permissions.includes(perm), `popover.json missing permission ${perm}`);
  }
});

test('native desktop chrome rules and macOS vibrancy config are in place', () => {
  const conf = JSON.parse(read('src-tauri/tauri.conf.json')) as { app?: { macOSPrivateApi?: boolean } };
  assert.equal(conf.app?.macOSPrivateApi, true);
  const css = read('src/style.css');
  assert.match(css, /body\s*\{[^}]*user-select:\s*none/);
  assert.match(css, /button\s*\{\s*cursor:\s*default;/);
  assert.match(css, /font-variant-numeric:\s*tabular-nums/);
  // Narrow windows overlay the Inspector rather than hiding it unconditionally.
  assert.doesNotMatch(css, /@media \(max-width: 960px\) \{\s*\.inspector-pane \{ display: none; \}/);
});

test('studio shell regressions stay guarded', () => {
  const conn = read('src-tauri/src/connection.rs');
  assert.match(conn, /matches!\(label,\s*"main"\s*\|\s*"popover"\)/);
  const statusBar = read('src/studio/StatusBar.svelte');
  assert.match(statusBar, /Server identity changed/);
  assert.ok(statusBar.indexOf("setup?.control === 'paused'") < statusBar.indexOf('setup?.pace'));
  const offline = read('src/OfflinePhotos.svelte');
  assert.match(offline, /if \(!album \|\| !album\.items\.length \|\| busy \|\| confirming\) return;/);
  const prefs = read('src/pages/Preferences.svelte');
  assert.match(prefs, /Upload on battery/);
  assert.match(prefs, /!folderOptsLoaded/);
});
