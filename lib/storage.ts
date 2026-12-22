import type { ScanReport } from './types';

const DB_NAME = 'lensaudit_db';
const DB_VERSION = 1;
const STORE_NAME = 'reports';
const FALLBACK_KEY = 'lensaudit_reports_v3';

function sanitizeReportForStorage(report: ScanReport): ScanReport {
  return {
    ...report,
    findings: report.findings.map((f) => ({ ...f, evidenceRaw: undefined })),
    sensitiveMatches: report.sensitiveMatches.map((s) => ({ ...s, rawValue: undefined })),
  };
}

function openDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    if (typeof indexedDB === 'undefined') {
      reject(new Error('IndexedDB unavailable'));
      return;
    }
    const req = indexedDB.open(DB_NAME, DB_VERSION);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(STORE_NAME)) {
        db.createObjectStore(STORE_NAME, { keyPath: 'id' });
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error ?? new Error('Failed to open IndexedDB'));
  });
}

/**
 * Load all saved scans (supports 100+ MB multi-file scans cleanly without the 5 MB localStorage cap).
 */
export async function loadReportsFromStorage(): Promise<ScanReport[]> {
  try {
    const db = await openDb();
    const rows = await new Promise<ScanReport[]>((resolve, reject) => {
      const tx = db.transaction(STORE_NAME, 'readonly');
      const store = tx.objectStore(STORE_NAME);
      const req = store.getAll();
      req.onsuccess = () => resolve((req.result as ScanReport[]) || []);
      req.onerror = () => reject(req.error);
    });
    db.close();
    if (rows.length > 0) {
      return rows.sort((a, b) => (b.scannedAt || '').localeCompare(a.scannedAt || ''));
    }
  } catch {
    // Fall back to localStorage below
  }

  try {
    const raw = localStorage.getItem(FALLBACK_KEY);
    if (raw) {
      const parsed = JSON.parse(raw) as ScanReport[];
      if (Array.isArray(parsed)) return parsed;
    }
  } catch {
    // Ignore read errors
  }
  return [];
}

/**
 * Persist reports to IndexedDB (retaining up to 15 full multi-MB reports) with secret stripping at rest.
 */
export async function saveReportsToStorage(reports: ScanReport[]): Promise<void> {
  const trimmed = reports.slice(0, 15).map(sanitizeReportForStorage);

  try {
    const db = await openDb();
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(STORE_NAME, 'readwrite');
      const store = tx.objectStore(STORE_NAME);
      store.clear();
      for (const report of trimmed) {
        store.put(report);
      }
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
    });
    db.close();
    return;
  } catch {
    // Fall back to localStorage for smaller bundles
  }

  try {
    localStorage.setItem(FALLBACK_KEY, JSON.stringify(trimmed.slice(0, 3)));
  } catch {
    // Ignore storage quota errors
  }
}
