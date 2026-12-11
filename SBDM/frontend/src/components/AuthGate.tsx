import React, { useEffect, useState } from 'react';
import { Shield, Lock, AlertTriangle, ServerOff } from 'lucide-react';
import type { AppProgramMode, UserInfo } from '../types/sbem';
import { apiFetch, getApiBase, setToken } from '../services/api';

interface Props {
  mode: AppProgramMode;
  onAuthenticated: (user: UserInfo) => void;
}

export const AuthGate: React.FC<Props> = ({ mode, onAuthenticated }) => {
  const [needsSetup, setNeedsSetup] = useState<boolean>(false);
  const [backendReachable, setBackendReachable] = useState<boolean | null>(null);
  const [username, setUsername] = useState('');
  const [email, setEmail] = useState('');
  const [fullName, setFullName] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    let active = true;
    apiFetch<{ needs_setup: boolean }>(mode, '/api/auth/bootstrap-status')
      .then((res) => {
        if (!active) return;
        setNeedsSetup(res.needs_setup);
        setBackendReachable(true);
      })
      .catch(() => {
        if (!active) return;
        setBackendReachable(false);
      });
    return () => {
      active = false;
    };
  }, [mode]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      if (needsSetup) {
        await apiFetch<UserInfo>(mode, '/api/auth/setup-admin', {
          method: 'POST',
          body: JSON.stringify({ username, email, full_name: fullName, password }),
        });
      }
      const loginRes = await apiFetch<{ access_token: string; user: UserInfo }>(
        mode,
        '/api/auth/login',
        {
          method: 'POST',
          body: JSON.stringify({ username, password }),
        }
      );
      setToken(mode, loginRes.access_token);
      onAuthenticated(loginRes.user);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Authentication failed');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div style={{ maxWidth: '460px', margin: '3.5rem auto', padding: '0 1rem' }}>
      <div className="card">
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem', marginBottom: '1rem' }}>
          {mode === 'ingestion' ? (
            <Shield size={28} style={{ color: 'var(--accent-blue)' }} />
          ) : (
            <AlertTriangle size={28} style={{ color: 'var(--accent-red)' }} />
          )}
          <div>
            <div className={mode === 'ingestion' ? 'badge badge-blue' : 'badge badge-red'}>
              {mode === 'ingestion' ? 'PROGRAM 1 • INGESTION' : 'PROGRAM 2 • EMERGENCY RECOVERY'}
            </div>
            <h2 style={{ fontSize: '1.15rem', marginTop: '0.25rem' }}>
              {needsSetup ? 'Initialize Administrator Account' : 'Authorized Operator Login'}
            </h2>
          </div>
        </div>

        {backendReachable === false && (
          <div
            style={{
              padding: '0.75rem',
              borderRadius: '8px',
              background: 'rgba(239, 68, 68, 0.14)',
              border: '1px solid rgba(239, 68, 68, 0.4)',
              fontSize: '0.8rem',
              marginBottom: '1rem',
              display: 'flex',
              gap: '0.5rem',
            }}
          >
            <ServerOff size={18} style={{ color: 'var(--accent-red)', flexShrink: 0 }} />
            <div>
              Backend API at <code className="mono">{getApiBase(mode)}</code> is not reachable. Start the
              backend server and configure <code className="mono">.env</code> to sign in.
            </div>
          </div>
        )}

        {error && (
          <div
            style={{
              padding: '0.65rem 0.85rem',
              borderRadius: '8px',
              background: 'rgba(239, 68, 68, 0.15)',
              border: '1px solid rgba(239, 68, 68, 0.4)',
              color: '#fca5a5',
              fontSize: '0.82rem',
              marginBottom: '0.9rem',
            }}
          >
            {error}
          </div>
        )}

        <form onSubmit={handleSubmit} style={{ display: 'flex', flexDirection: 'column', gap: '0.85rem' }}>
          <div>
            <label style={{ display: 'block', fontSize: '0.78rem', color: 'var(--text-secondary)', marginBottom: '0.3rem' }}>
              Username
            </label>
            <input
              className="input"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              required
              placeholder="admin"
            />
          </div>

          {needsSetup && (
            <>
              <div>
                <label style={{ display: 'block', fontSize: '0.78rem', color: 'var(--text-secondary)', marginBottom: '0.3rem' }}>
                  Email
                </label>
                <input
                  className="input"
                  type="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  required
                  placeholder="secops@enterprise.local"
                />
              </div>
              <div>
                <label style={{ display: 'block', fontSize: '0.78rem', color: 'var(--text-secondary)', marginBottom: '0.3rem' }}>
                  Full Name
                </label>
                <input
                  className="input"
                  value={fullName}
                  onChange={(e) => setFullName(e.target.value)}
                  required
                  placeholder="Security Administrator"
                />
              </div>
            </>
          )}

          <div>
            <label style={{ display: 'block', fontSize: '0.78rem', color: 'var(--text-secondary)', marginBottom: '0.3rem' }}>
              Password (Argon2id)
            </label>
            <input
              className="input"
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              required
              minLength={8}
              placeholder="••••••••••••"
            />
          </div>

          <button
            type="submit"
            disabled={loading}
            className={`btn ${mode === 'ingestion' ? 'btn-blue' : 'btn-red'}`}
            style={{ marginTop: '0.35rem' }}
          >
            <Lock size={15} />
            {loading ? 'Authenticating...' : needsSetup ? 'Create Admin & Sign In' : 'Sign In'}
          </button>
        </form>
      </div>
    </div>
  );
};
