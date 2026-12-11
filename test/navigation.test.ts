import assert from 'node:assert/strict';
import { test } from 'node:test';
import { restoredPage, shortcutPage } from '../src/navigation.ts';

test('restores only an available route for the current verified connection and account', () => {
  const raw = JSON.stringify({ scope: 'server-account-a', page: 'wallet' });
  assert.equal(restoredPage(raw, 'server-account-a', true), 'wallet');
  assert.equal(restoredPage(raw, 'server-account-a', false), 'overview');
  assert.equal(restoredPage(raw, 'server-account-b', true), 'overview');
  assert.equal(restoredPage(raw, '', true), 'overview');
  assert.equal(restoredPage('{', 'server-account-a', true), 'overview');
  assert.equal(restoredPage('{"scope":"server-account-a","page":"approve-restore"}', 'server-account-a', true), 'overview');
});

test('uses Command on macOS and Control on Windows and Linux for number shortcuts', () => {
  const event = { key: '2', metaKey: false, ctrlKey: false, shiftKey: false, altKey: false };
  assert.equal(shortcutPage({ ...event, metaKey: true }, true), 'folders');
  assert.equal(shortcutPage({ ...event, ctrlKey: true }, false), 'folders');
  assert.equal(shortcutPage({ ...event, ctrlKey: true }, true), null);
  assert.equal(shortcutPage({ ...event, metaKey: true }, false), null);
  assert.equal(shortcutPage({ ...event, metaKey: true, ctrlKey: true }, true), null);
  assert.equal(shortcutPage({ ...event, metaKey: true, shiftKey: true }, true), null);
  assert.equal(shortcutPage({ ...event, ctrlKey: true, altKey: true }, false), null);
  // FL-868: Keep offline sits right after Folders to back up, so everything after it moved down one.
  assert.equal(shortcutPage({ ...event, key: '3', ctrlKey: true }, false), 'offline');
  assert.equal(shortcutPage({ ...event, key: '4', ctrlKey: true }, false), 'sources');
  assert.equal(shortcutPage({ ...event, key: '7', ctrlKey: true }, false), 'computer-backup');
  assert.equal(shortcutPage({ ...event, key: '9', ctrlKey: true }, false), 'backups');
  assert.equal(shortcutPage({ ...event, key: '0', ctrlKey: true }, false), null);
});
