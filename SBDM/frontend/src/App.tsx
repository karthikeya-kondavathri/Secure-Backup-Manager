import React, { useEffect, useState } from 'react';
import { AlertTriangle, LogOut, BookOpen } from 'lucide-react';
import type { UserInfo } from './types/sbem';
import { apiFetch, getToken, setToken } from './services/api';
import { AuthGate } from './components/AuthGate';
import { ArchitectureDiagram } from './components/ArchitectureDiagram';
import { RecoveryDashboard } from './pages/recovery/RecoveryDashboard';

export function App() {
  const [showGuide, setShowGuide] = useState(false);
  const [recoveryUser, setRecoveryUser] = useState<UserInfo | null>(null);

  useEffect(() => {
    if (getToken('recovery')) {
      apiFetch<UserInfo>('recovery', '/api/auth/me')
        .then((u) => setRecoveryUser(u))
        .catch(() => setToken('recovery', null));
    }
  }, []);

  const handleLogout = () => {
    setToken('recovery', null);
    setRecoveryUser(null);
  };

  return (
    <div className="sbem-shell">
      <header className="sbem-header">
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
          <AlertTriangle size={24} style={{ color: 'var(--accent-red)' }} />
          <div>
            <div style={{ fontWeight: 700, fontSize: '0.98rem' }}>
              SBDM — Emergency Decryption & Recovery Manager
            </div>
            <div style={{ fontSize: '0.73rem', color: 'var(--text-secondary)' }}>
              Independent Recovery Engine (:8002) • Explicit Authorization Required
            </div>
          </div>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem' }}>
          <button
            className={`btn ${showGuide ? 'btn-cyan' : 'btn-ghost'}`}
            style={{ padding: '0.4rem 0.75rem', fontSize: '0.78rem' }}
            onClick={() => setShowGuide((v) => !v)}
          >
            <BookOpen size={14} /> {showGuide ? 'Back to Console' : 'How It Works'}
          </button>

          {recoveryUser && (
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
              <span className="badge badge-cyan">{recoveryUser.username} ({recoveryUser.role})</span>
              <button className="btn btn-ghost" style={{ padding: '0.35rem 0.65rem' }} onClick={handleLogout} title="Sign Out">
                <LogOut size={14} />
              </button>
            </div>
          )}
        </div>
      </header>

      {showGuide ? (
        <div className="sbem-main">
          <div style={{ marginBottom: '1rem' }}>
            <h1 style={{ fontSize: '1.35rem', fontWeight: 700 }}>
              SBDM Architecture — Emergency Decryption & Recovery
            </h1>
          </div>
          <ArchitectureDiagram mode="recovery" />
        </div>
      ) : recoveryUser ? (
        <RecoveryDashboard />
      ) : (
        <>
          <div style={{ maxWidth: '1100px', margin: '1.5rem auto 0', padding: '0 1rem', width: '100%' }}>
            <ArchitectureDiagram mode="recovery" />
          </div>
          <AuthGate mode="recovery" onAuthenticated={(u) => setRecoveryUser(u)} />
        </>
      )}
    </div>
  );
}

export default App;
