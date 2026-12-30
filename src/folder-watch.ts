// FL-1926: Folders to back up. What each watched folder's row says, from the status the backend
// works out (src-tauri/src/folder_watch.rs). Copy follows the approved FL-800 mock.
import { formatBytes, importProgress, type OverallProgress } from './ui-state.ts';

export type FolderStatus = 'watching' | 'uploading' | 'waiting' | 'needs-you' | 'paused';
export type FolderReason = 'server' | 'metered' | 'battery' | 'drive' | 'access' | 'unregistered' | 'revoked' | 'other';
export type FolderView = { state: string; total: number; completed: number; logicalBytes: number; completedBytes?: number; code: string | null; overall?: OverallProgress | null };
export type WatchedFolder = {
  slot: string; id: string; name: string; path: string; album: string | null;
  status: FolderStatus; reason: FolderReason | null; drive: string | null; files: number | null; view: FolderView | null;
  etaSeconds?: number | null;
  etaText?: string | null;
  pausedUntil?: number | null;
};
export type PopoverFolderRow = {
  slot: string;
  name: string;
  status: FolderStatus;
  reason: FolderReason | null;
  completed: number;
  total: number;
  completedBytes: number;
  totalBytes: number;
  percent: number;
  etaSeconds: number | null;
  etaText: string | null;
};
export type PopoverFolders = {
  title: string;
  sub: string;
  tone: 'clear' | 'busy' | 'quiet' | 'bad';
  totalCount: number;
  uploadingCount: number;
  needsYouCount: number;
  allPaused: boolean;
  timedPauseRemainingSecs: number | null;
  rows: PopoverFolderRow[];
};
export type Tone = 'ok' | 'wait' | 'off' | 'bad';
/** The one fix a folder that needs you offers. */
export type Fix = { label: string; action: 'show' | 'access' | 'resume' };
export type FolderRow = { tone: Tone; pill: string; line: string; fix: Fix | null; progress: { percent: number; left: string } | null };

/** Formats estimated seconds left for an uploading folder (e.g. `< 1 min left`, `~2 min left`). */
export function formatEta(seconds: number | null | undefined): string | null {
  if (typeof seconds !== 'number' || !Number.isFinite(seconds) || seconds <= 0) return null;
  const secs = Math.round(seconds);
  if (secs < 60) return '< 1 min left';
  const totalMinutes = Math.floor((secs + 30) / 60);
  if (totalMinutes < 60) return `~${totalMinutes} min left`;
  if (totalMinutes < 24 * 60) {
    const hours = Math.floor(totalMinutes / 60);
    const minutes = totalMinutes % 60;
    const unit = hours === 1 ? 'hr' : 'hrs';
    return minutes === 0 ? `~${hours} ${unit} left` : `~${hours} ${unit} ${minutes} min left`;
  }
  const days = Math.floor((secs + 43_200) / 86_400);
  return days <= 1 ? '~1 day left' : `~${days} days left`;
}

/** Formats remaining time on a timed "Pause for 1 Hour" (e.g. `< 1 min`, `42 min`, `1 hr`). */
export function formatPauseRemaining(seconds: number | null | undefined): string | null {
  if (typeof seconds !== 'number' || !Number.isFinite(seconds) || seconds <= 0) return null;
  const secs = Math.round(seconds);
  if (secs < 60) return '< 1 min';
  const minutes = Math.floor((secs + 30) / 60);
  if (minutes < 60) return `${minutes} min`;
  const hours = Math.floor(minutes / 60);
  const rem = minutes % 60;
  const unit = hours === 1 ? 'hr' : 'hrs';
  return rem === 0 ? `${hours} ${unit}` : `${hours} ${unit} ${rem} min`;
}

/** Compact progress text for one uploading row in the menu-bar popover. */
export function formatPopoverProgress(row: Pick<PopoverFolderRow, 'completed' | 'total' | 'completedBytes' | 'totalBytes'>): string {
  const items = `${row.completed.toLocaleString('en-US')} of ${row.total.toLocaleString('en-US')}`;
  if (row.totalBytes > 0) {
    return `${items} · ${formatBytes(row.completedBytes)} / ${formatBytes(row.totalBytes)}`;
  }
  return items;
}

/** Status label shown on the right of Background work in the menu-bar popover. */
export function popoverBackgroundStat(folders: PopoverFolders, importActive: boolean): string {
  if (folders.uploadingCount > 0) return folders.title;
  if (importActive) return 'Copying photos…';
  if (folders.needsYouCount > 0) return folders.title;
  if (folders.allPaused) {
    const remaining = formatPauseRemaining(folders.timedPauseRemainingSecs);
    return remaining ? `Paused · ${remaining}` : 'Paused';
  }
  if (folders.totalCount > 0) return folders.title;
  return 'Up to date';
}

const pills: Record<FolderStatus, [Tone, string]> = {
  watching: ['ok', 'Watching'],
  uploading: ['wait', 'Uploading'],
  waiting: ['off', 'Waiting for server'],
  'needs-you': ['bad', 'Needs you'],
  paused: ['off', 'Paused'],
};

function problem(folder: WatchedFolder): { line: string; fix: Fix | null } {
  switch (folder.reason) {
    case 'drive':
      return folder.drive
        ? { line: `The drive “${folder.drive}” isn’t connected. Nothing is lost; backing up carries on when it’s back.`, fix: { label: 'Show Me Where It Was', action: 'show' } }
        : { line: 'This folder can’t be found. Nothing is lost; backing up carries on when it’s back.', fix: { label: 'Show Me Where It Was', action: 'show' } };
    case 'access':
      return { line: 'Frameleaf no longer has permission to open this folder. Nothing is lost; backing up carries on once it does.', fix: { label: 'Give Access…', action: 'access' } };
    case 'unregistered':
      return { line: 'Your server hasn’t accepted this folder yet. Nothing is uploaded until it does.', fix: { label: 'Try Again', action: 'resume' } };
    case 'revoked':
      // FL-1645: nothing here brings it back, so no fix; Remove… on the row clears it.
      return { line: 'This folder was removed from Frameleaf on your server. Copies already there stay.', fix: null };
    default:
      return { line: 'Backing up this folder stopped. Nothing is lost; try again, or remove the folder and add it again.', fix: { label: 'Try Again', action: 'resume' } };
  }
}

const count = (n: number) => `${n.toLocaleString('en-US')} ${n === 1 ? 'photo or video' : 'photos and videos'}`;

/** A folder's pill, its one status line, its one fix when it needs you, and progress while uploading. */
export function folderRow(folder: WatchedFolder, nowSecs: number = Math.floor(Date.now() / 1000)): FolderRow {
  const [tone, pill] = folder.status === 'waiting' && folder.reason !== 'server' ? ['off' as const, 'Waiting'] : pills[folder.status];
  switch (folder.status) {
    case 'uploading': {
      const view = folder.view ?? { state: 'copying', total: 0, completed: 0, logicalBytes: 0, code: null };
      const progress = importProgress(view);
      const percent = progress.total > 0 ? Math.round((progress.completed / progress.total) * 100) : 0;
      const remaining = progress.bytes ? `${formatBytes(progress.bytes.total - progress.bytes.completed)} to go` : `${(progress.total - progress.completed).toLocaleString('en-US')} to go`;
      const eta = folder.etaText || formatEta(folder.etaSeconds);
      const left = eta ? `${remaining} · ${eta}` : remaining;
      return { tone, pill, line: `Uploading ${progress.completed.toLocaleString('en-US')} of ${progress.total.toLocaleString('en-US')}`, fix: null, progress: { percent, left } };
    }
    case 'waiting':
      return {
        tone, pill, fix: null, progress: null,
        line: folder.reason === 'metered'
          ? 'You’re on a metered connection. New photos are noted and upload on a regular connection.'
          : folder.reason === 'battery'
            ? 'This computer is on battery. New photos are noted and upload when it’s plugged in.'
            : 'Your server can’t be reached. New photos are noted and upload when it’s back.',
      };
    case 'needs-you':
      return { tone, pill, progress: null, ...problem(folder) };
    case 'paused': {
      const remaining = typeof folder.pausedUntil === 'number' && folder.pausedUntil > nowSecs
        ? formatPauseRemaining(folder.pausedUntil - nowSecs)
        : null;
      return {
        tone, pill, fix: null, progress: null,
        line: remaining
          ? `Paused for 1 hour · resumes in ${remaining}. New photos are noted and wait until then.`
          : 'Paused by you. New photos are noted and wait until you resume.',
      };
    }
    default:
      return { tone, pill, line: folder.files === null ? 'Up to date' : `Up to date · ${count(folder.files)}`, fix: null, progress: null };
  }
}

/** Where the folder's photos go. */
export function destination(folder: Pick<WatchedFolder, 'album'>): string {
  return folder.album ? `To your library and the album “${folder.album}”` : 'To your library';
}

/** The page's pill, in the toolbar. */
export function pagePill(folders: WatchedFolder[]): [Tone, string] {
  if (!folders.length) return ['off', 'No folders yet'];
  const needs = folders.filter(folder => folder.status === 'needs-you').length;
  if (needs) return ['bad', needs === 1 ? '1 folder needs you' : `${needs} folders need you`];
  if (folders.some(folder => folder.status === 'uploading')) return ['wait', 'Uploading'];
  if (serverBanner(folders)) return ['off', 'Waiting for server'];
  if (folders.some(folder => folder.status === 'waiting')) return ['off', 'Waiting'];
  const paused = folders.filter(folder => folder.status === 'paused').length;
  if (paused === folders.length) return ['off', 'Paused'];
  if (paused) return ['off', paused === 1 ? '1 folder paused' : `${paused} folders paused`];
  return ['ok', 'Watching'];
}

/** Every folder that isn't paused is waiting for the server: show the banner with Try Now. */
export function serverBanner(folders: WatchedFolder[]): boolean {
  return folders.some(folder => folder.status === 'waiting' && folder.reason === 'server');
}

/** The drive or folder icon. */
export function folderIcon(path: string): 'drive' | 'folder' {
  return path.startsWith('/Volumes/') || path.startsWith('/media/') || path.startsWith('/run/media/') || /^[D-Z]:/i.test(path) ? 'drive' : 'folder';
}
