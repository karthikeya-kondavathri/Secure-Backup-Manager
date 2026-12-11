import type { AppProgramMode } from '../types/sbem';

const INGESTION_API = import.meta.env.VITE_INGESTION_API_URL || 'http://127.0.0.1:8001';
const RECOVERY_API = import.meta.env.VITE_RECOVERY_API_URL || 'http://127.0.0.1:8002';

export function getApiBase(mode: AppProgramMode): string {
  return mode === 'ingestion' ? INGESTION_API : RECOVERY_API;
}

export function getToken(mode: AppProgramMode): string | null {
  return localStorage.getItem(`sbem_token_${mode}`);
}

export function setToken(mode: AppProgramMode, token: string | null): void {
  const key = `sbem_token_${mode}`;
  if (token) localStorage.setItem(key, token);
  else localStorage.removeItem(key);
}

export async function apiFetch<T>(
  mode: AppProgramMode,
  path: string,
  options: RequestInit = {}
): Promise<T> {
  const base = getApiBase(mode);
  const token = getToken(mode);
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...(options.headers as Record<string, string> | undefined),
  };
  if (token) {
    headers['Authorization'] = `Bearer ${token}`;
  }

  const res = await fetch(`${base}${path}`, { ...options, headers });
  if (!res.ok) {
    let detail = `HTTP ${res.status}`;
    try {
      const errBody = await res.json();
      if (errBody.detail) detail = typeof errBody.detail === 'string' ? errBody.detail : JSON.stringify(errBody.detail);
    } catch {
      // ignore non-json error
    }
    throw new Error(detail);
  }
  return res.json() as Promise<T>;
}

export function formatBytes(bytes: number): string {
  if (!bytes || bytes === 0) return '0 B';
  const k = 1024;
  const sizes = ['B', 'KB', 'MB', 'GB', 'TB'];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return `${(bytes / Math.pow(k, i)).toFixed(i === 0 ? 0 : 2)} ${sizes[i]}`;
}
