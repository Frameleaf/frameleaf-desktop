// State of the external media copy. It lives outside MediaCopy.svelte so the copy keeps running, and
// keeps its outcome, while the Backups page is closed. Only cancelCopy cancels it.
import { get, writable } from 'svelte/store';
import type { Platform } from './ui-state.ts';
import { explainError } from './errors.ts';

export type SavedCopy = { path: string; originals: number; bytes: number };
export type CopyState = { copying: boolean; cancelling: boolean; saved: SavedCopy | null; message: string };
export type CopyProgress = { stage: string; receivedBytes: number; totalBytes: number | null };
type Invoke = (command: string, args?: Record<string, unknown>) => Promise<unknown>;

const idle: CopyState = { copying: false, cancelling: false, saved: null, message: '' };
export const mediaCopy = writable<CopyState>(idle);
export const mediaCopyProgress = writable<CopyProgress | null>(null);
// The library session the running copy belongs to; cancelling names it so a switched library cannot be cancelled by mistake.
let copyEpoch: number | null = null;

function parseProgress(raw: unknown): CopyProgress | null {
  if (!raw || typeof raw !== 'object') return null;
  const data = raw as Record<string, unknown>;
  const stage = typeof data.stage === 'string'
    ? data.stage
    : typeof data.phase === 'string'
      ? data.phase
      : 'downloading';
  const received = typeof data.receivedBytes === 'number'
    ? data.receivedBytes
    : typeof data.received === 'number'
      ? data.received
      : typeof data.bytes === 'number'
        ? data.bytes
        : 0;
  const total = typeof data.totalBytes === 'number'
    ? data.totalBytes
    : typeof data.total === 'number'
      ? data.total
      : null;
  return {
    stage,
    receivedBytes: Number.isFinite(received) && received >= 0 ? received : 0,
    totalBytes: total !== null && Number.isFinite(total) && total > 0 ? total : null,
  };
}

const safeDrive: Record<Platform, string> = { mac: 'an APFS drive', windows: 'an NTFS drive', linux: 'an ext4 drive' };
export function explainCopy(error: unknown, platform: Platform): string {
  // Wording only this page uses; every other code takes the shared copy in errors.ts.
  const errors: Record<string, string> = {
    // Names the file system to choose on this platform.
    media_copy_destination_unsupported: `Choose a drive that can safely save a copy without replacing another file, such as ${safeDrive[platform]}.`,
    // Here these two codes are about saving a media copy, not about signing in or a missing server feature in general.
    sign_in_required: 'Sign in to your library before saving a media copy.',
    server_http_404: 'This server does not provide the preservation packages needed for Desktop copies.',
  };
  const code = String(error);
  return Object.hasOwn(errors, code) ? errors[code]! : explainError(error, 'The media copy could not be completed. Check your server and drive, then try again.');
}

export async function saveCopy(invoke: Invoke, packageId: string, epoch: number, platform: Platform): Promise<void> {
  if (get(mediaCopy).copying) return;
  copyEpoch = epoch;
  mediaCopyProgress.set(null);
  mediaCopy.set({ ...idle, copying: true });
  const listener: { stop: (() => void) | null } = { stop: null };
  let finished = false;
  if (typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window) {
    void import('@tauri-apps/api/event')
      .then(({ listen }) => listen('media-copy-progress', event => {
        if (!finished) {
          const parsed = parseProgress(event.payload);
          if (parsed) mediaCopyProgress.set(parsed);
        }
      }))
      .then(stop => { if (finished) stop(); else listener.stop = stop; })
      .catch(() => {});
  }
  try { mediaCopy.set({ ...idle, saved: await invoke('save_preservation_copy', { packageId, epoch }) as SavedCopy | null }); }
  catch (error) { mediaCopy.set({ ...idle, message: explainCopy(error, platform) }); }
  finally { finished = true; listener.stop?.(); listener.stop = null; mediaCopyProgress.set(null); copyEpoch = null; }
}

export async function cancelCopy(invoke: Invoke, platform: Platform): Promise<void> {
  if (copyEpoch === null) return;
  mediaCopy.update(state => ({ ...state, cancelling: true }));
  try { await invoke('cancel_preservation_copy', { epoch: copyEpoch }); }
  catch (error) { mediaCopy.update(state => ({ ...state, cancelling: false, message: explainCopy(error, platform) })); }
}
