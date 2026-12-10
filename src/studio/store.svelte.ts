// Reactive Studio shell state (Svelte 5 runes): Inspector, Live Activity Drawer, Command Palette,
// floating toasts, native window focus, drag-hover overlay, desktop preferences, and telemetry.
import { invoke, isTauri } from '@tauri-apps/api/core';

export type InspectorFact = { label: string; value: string; tone?: 'ok' | 'ai' | 'warn' | 'bad' | 'muted'; selectable?: boolean };
export type InspectorAction = { label: string; primary?: boolean; run: () => void };
export type InspectorItem = {
  id: string;
  eyebrow?: string;
  title: string;
  subtitle?: string;
  tone?: 'accent' | 'ai' | 'teal' | 'blue' | 'warn' | 'bad' | 'muted';
  facts?: InspectorFact[];
  path?: string;
  note?: string;
  actions?: InspectorAction[];
};

export type ActivityEntry = {
  id: number;
  timestampMs: number;
  category: 'ai' | 'import' | 'backup' | 'server' | 'app' | string;
  level: 'info' | 'ok' | 'warn' | 'error' | string;
  message: string;
};

export type DesktopPreferences = {
  theme: 'system' | 'dark' | 'light';
  teardownOnClose: boolean;
  inspectorOpen: boolean;
  notifyImports: boolean;
};

export type StudioToast = {
  id: number;
  message: string;
  tone: 'accent' | 'ai' | 'warn' | 'bad' | 'muted';
};

export type TelemetrySnapshot = {
  aiItemsPerMin: number[];
  transferMbPerSec: number[];
  activeWorkloads: number;
  workerState: string;
  importActive: boolean;
  backupActive: boolean;
};

const PREFS_KEY = 'frameleaf.desktop-prefs.v1';

function emptyTelemetry(): TelemetrySnapshot {
  return {
    aiItemsPerMin: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    transferMbPerSec: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    activeWorkloads: 0,
    workerState: '',
    importActive: false,
    backupActive: false,
  };
}

function loadCachedPrefs(): DesktopPreferences {
  try {
    const raw = localStorage.getItem(PREFS_KEY);
    if (raw) {
      const parsed = JSON.parse(raw) as Partial<DesktopPreferences>;
      return {
        theme: parsed.theme === 'dark' || parsed.theme === 'light' ? parsed.theme : 'system',
        teardownOnClose: parsed.teardownOnClose ?? true,
        inspectorOpen: parsed.inspectorOpen ?? true,
        notifyImports: parsed.notifyImports ?? true,
      };
    }
  } catch { /* defaults apply */ }
  return { theme: 'system', teardownOnClose: true, inspectorOpen: true, notifyImports: true };
}

let toastSeq = 0;
let localLogSeq = 0;

class StudioStore {
  prefs = $state<DesktopPreferences>(loadCachedPrefs());
  inspectorOpen = $state(this.prefs.inspectorOpen);
  inspector = $state<InspectorItem | null>(null);
  activityOpen = $state(false);
  activityLogs = $state<ActivityEntry[]>([]);
  cmdOpen = $state(false);
  windowFocused = $state(true);
  dragHover = $state<{ active: boolean; count: number }>({ active: false, count: 0 });
  toasts = $state<StudioToast[]>([]);
  telemetry = $state<TelemetrySnapshot>(emptyTelemetry());
  private saveChain: Promise<void> = Promise.resolve();

  applyTheme(theme: DesktopPreferences['theme']) {
    if (typeof document === 'undefined') return;
    if (theme === 'system') {
      document.documentElement.removeAttribute('data-theme');
    } else {
      document.documentElement.setAttribute('data-theme', theme);
    }
  }

  applyRemotePreferences(saved: DesktopPreferences) {
    this.prefs = saved;
    this.inspectorOpen = saved.inspectorOpen;
    this.applyTheme(saved.theme);
    try { localStorage.setItem(PREFS_KEY, JSON.stringify(saved)); } catch { /* ignore */ }
  }

  async syncPreferences() {
    this.applyTheme(this.prefs.theme);
    if (!isTauri()) return;
    try {
      const saved = await invoke<DesktopPreferences>('desktop_preferences_get');
      if (saved) this.applyRemotePreferences(saved);
    } catch { /* synthetic test harness may omit this command */ }
  }

  savePreferences(patch: Partial<DesktopPreferences>): Promise<boolean> {
    const run = async (): Promise<boolean> => {
      const prev = this.prefs;
      const prevInspectorOpen = this.inspectorOpen;
      const touchesInspector = 'inspectorOpen' in patch;
      const next: DesktopPreferences = { ...prev, ...patch };
      this.prefs = next;
      if (touchesInspector) this.inspectorOpen = next.inspectorOpen;
      this.applyTheme(next.theme);
      if (!isTauri()) {
        try { localStorage.setItem(PREFS_KEY, JSON.stringify(next)); } catch { /* ignore */ }
        return true;
      }
      try {
        const saved = await invoke<DesktopPreferences>('desktop_preferences_set', { value: next });
        const committed = saved ?? next;
        this.prefs = committed;
        if (touchesInspector) this.inspectorOpen = committed.inspectorOpen;
        this.applyTheme(committed.theme);
        try { localStorage.setItem(PREFS_KEY, JSON.stringify(committed)); } catch { /* ignore */ }
        return true;
      } catch {
        this.prefs = prev;
        if (touchesInspector) this.inspectorOpen = prevInspectorOpen;
        this.applyTheme(prev.theme);
        return false;
      }
    };
    const result = this.saveChain.then(run, run);
    this.saveChain = result.then(() => undefined, () => undefined);
    return result;
  }

  toggleInspector(force?: boolean) {
    const next = force !== undefined ? force : !this.inspectorOpen;
    this.inspectorOpen = next;
    void this.savePreferences({ inspectorOpen: next });
  }

  inspect(item: InspectorItem, openIfClosed = false) {
    this.inspector = item;
    if (openIfClosed && !this.inspectorOpen) {
      this.inspectorOpen = true;
    }
  }

  clearInspector() {
    this.inspector = null;
  }

  resetSession() {
    this.inspector = null;
    this.cmdOpen = false;
    this.dragHover = { active: false, count: 0 };
    this.telemetry = emptyTelemetry();
    this.activityLogs = [];
  }

  toggleActivity(force?: boolean) {
    this.activityOpen = force !== undefined ? force : !this.activityOpen;
  }

  pushActivity(category: ActivityEntry['category'], level: ActivityEntry['level'], message: string) {
    const entry: ActivityEntry = {
      id: --localLogSeq,
      timestampMs: Date.now(),
      category,
      level,
      message,
    };
    this.activityLogs = [entry, ...this.activityLogs].slice(0, 200);
  }

  prependServerActivity(entry: ActivityEntry) {
    if (this.activityLogs.some(item => item.id === entry.id)) return;
    this.activityLogs = [entry, ...this.activityLogs].slice(0, 200);
  }

  async loadActivity() {
    if (!isTauri()) return;
    try {
      const recent = await invoke<ActivityEntry[]>('activity_log_recent');
      if (Array.isArray(recent)) {
        const merged = new Map<number, ActivityEntry>();
        for (const entry of this.activityLogs) merged.set(entry.id, entry);
        for (const entry of recent) merged.set(entry.id, entry);
        this.activityLogs = [...merged.values()]
          .sort((a, b) => b.timestampMs - a.timestampMs || b.id - a.id)
          .slice(0, 200);
      }
    } catch { /* ignore in synthetic harnesses */ }
  }

  async refreshTelemetry() {
    if (!isTauri()) return;
    try {
      const snap = await invoke<TelemetrySnapshot>('telemetry_snapshot');
      if (snap && Array.isArray(snap.aiItemsPerMin)) {
        this.telemetry = snap;
      }
    } catch { /* ignore in synthetic harnesses */ }
  }

  toast(message: string, tone: StudioToast['tone'] = 'accent') {
    const id = ++toastSeq;
    this.toasts = [...this.toasts, { id, message, tone }];
    setTimeout(() => {
      this.toasts = this.toasts.filter(item => item.id !== id);
    }, 2800);
  }
}

export const studio = new StudioStore();
