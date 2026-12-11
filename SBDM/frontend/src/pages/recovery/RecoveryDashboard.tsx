import React, { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  Database,
  FileSearch,
  History,
  Lock,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  CheckCircle2,
  XCircle,
} from 'lucide-react';
import type {
  AuditLogItem,
  EncryptedExplorerItem,
  RecoveryOverview,
  RecoveryRequestItem,
} from '../../types/sbem';
import { apiFetch, formatBytes } from '../../services/api';
import { ArchitectureDiagram } from '../../components/ArchitectureDiagram';

type Tab = 'overview' | 'explorer' | 'emergency' | 'history' | 'audit';

export const RecoveryDashboard: React.FC = () => {
  const [tab, setTab] = useState<Tab>('overview');
  const [overview, setOverview] = useState<RecoveryOverview | null>(null);
  const [files, setFiles] = useState<EncryptedExplorerItem[]>([]);
  const [search, setSearch] = useState('');
  const [selectedIds, setSelectedIds] = useState<number[]>([]);
  const [inspectedFile, setInspectedFile] = useState<any | null>(null);
  const [requests, setRequests] = useState<RecoveryRequestItem[]>([]);
  const [selectedReport, setSelectedReport] = useState<any | null>(null);
  const [auditLogs, setAuditLogs] = useState<AuditLogItem[]>([]);
  const [chainStatus, setChainStatus] = useState<{ chain_valid: boolean; entries_checked: number } | null>(null);

  // Emergency Recovery Form
  const [emergencyReason, setEmergencyReason] = useState('');
  const [destinationDir, setDestinationDir] = useState('./recovered_files');
  const [confirmationPhrase, setConfirmationPhrase] = useState('');
  const [stage2Passphrase, setStage2Passphrase] = useState('');
  const [stage1Passphrase, setStage1Passphrase] = useState('');
  const [busy, setBusy] = useState(false);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const loadAll = useCallback(async () => {
    try {
      const [ov, exp, reqs, logs] = await Promise.all([
        apiFetch<RecoveryOverview>('recovery', '/api/recovery/overview'),
        apiFetch<EncryptedExplorerItem[]>(
          'recovery',
          `/api/recovery/explorer${search ? `?search=${encodeURIComponent(search)}` : ''}`
        ),
        apiFetch<RecoveryRequestItem[]>('recovery', '/api/recovery/requests'),
        apiFetch<AuditLogItem[]>('recovery', '/api/recovery/audit-logs?limit=100'),
      ]);
      setOverview(ov);
      setFiles(exp);
      setRequests(reqs);
      setAuditLogs(logs);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to load Program 2 data');
    }
  }, [search]);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  const toggleSelect = (id: number) => {
    setSelectedIds((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  };

  const inspectFile = async (id: number) => {
    const details = await apiFetch<any>('recovery', `/api/recovery/explorer/${id}`);
    setInspectedFile(details);
  };

  const handleInitiateRecovery = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    setStatusMsg(null);
    setBusy(true);
    try {
      const req = await apiFetch<RecoveryRequestItem>('recovery', '/api/recovery/initiate', {
        method: 'POST',
        body: JSON.stringify({
          emergency_reason: emergencyReason,
          file_ids: selectedIds,
          destination_dir: destinationDir,
          confirmation_phrase: confirmationPhrase,
          stage2_passphrase: stage2Passphrase,
          stage1_passphrase: stage1Passphrase,
        }),
      });
      setStage1Passphrase('');
      setStage2Passphrase('');
      setConfirmationPhrase('');
      setStatusMsg(
        `Emergency Recovery ${req.request_uuid} completed (${req.status}): ${req.succeeded_files}/${req.total_files} restored. Encrypted DB copies remain untouched.`
      );
      await loadAll();
      const rep = await apiFetch<any>('recovery', `/api/recovery/requests/${req.request_uuid}`);
      setSelectedReport(rep);
      setTab('history');
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Emergency recovery failed');
    } finally {
      setBusy(false);
    }
  };

  const handleVerifyAuditChain = async () => {
    const res = await apiFetch<{ chain_valid: boolean; entries_checked: number }>(
      'recovery',
      '/api/recovery/audit-logs/verify'
    );
    setChainStatus(res);
  };

  return (
    <div className="sbem-layout">
      <aside className="sbem-sidebar">
        <button className={`nav-btn ${tab === 'overview' ? 'active-red' : ''}`} onClick={() => setTab('overview')}>
          <Database size={16} /> Overview & Architecture
        </button>
        <button className={`nav-btn ${tab === 'explorer' ? 'active-red' : ''}`} onClick={() => setTab('explorer')}>
          <FileSearch size={16} /> Encrypted Explorer ({files.length})
        </button>
        <button className={`nav-btn ${tab === 'emergency' ? 'active-red' : ''}`} onClick={() => setTab('emergency')}>
          <ShieldAlert size={16} /> Emergency Recovery ({selectedIds.length})
        </button>
        <button className={`nav-btn ${tab === 'history' ? 'active-red' : ''}`} onClick={() => setTab('history')}>
          <History size={16} /> Recovery Reports
        </button>
        <button className={`nav-btn ${tab === 'audit' ? 'active-red' : ''}`} onClick={() => setTab('audit')}>
          <ShieldCheck size={16} /> Audit & Integrity
        </button>
      </aside>

      <main className="sbem-main">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1rem' }}>
          <div>
            <h1 style={{ fontSize: '1.35rem', fontWeight: 700 }}>Program 2 — Emergency Decryption & Recovery</h1>
            <p style={{ fontSize: '0.83rem', color: 'var(--text-secondary)' }}>
              Zero automatic decryption • Explicit human authorization • Immutable encrypted database repository
            </p>
          </div>
          <div style={{ display: 'flex', gap: '0.6rem' }}>
            <button className="btn btn-red" onClick={() => setTab('emergency')}>
              <AlertTriangle size={15} /> INITIATE EMERGENCY RECOVERY
            </button>
            <button className="btn btn-ghost" onClick={loadAll}>
              <RefreshCw size={15} />
            </button>
          </div>
        </div>

        {statusMsg && (
          <div className="card" style={{ borderColor: 'rgba(16,185,129,0.5)', background: 'rgba(16,185,129,0.08)', marginBottom: '1rem', fontSize: '0.85rem', color: '#6ee7b7' }}>
            {statusMsg}
          </div>
        )}
        {errorMsg && (
          <div className="card" style={{ borderColor: 'rgba(239,68,68,0.5)', background: 'rgba(239,68,68,0.08)', marginBottom: '1rem', fontSize: '0.85rem', color: '#fca5a5' }}>
            {errorMsg}
          </div>
        )}

        <div className="stat-grid">
          <div className="stat-card">
            <div className="stat-label" style={{ color: 'var(--accent-blue)' }}>Encrypted Files</div>
            <div className="stat-value" style={{ color: 'var(--accent-blue)' }}>{overview?.total_encrypted_files ?? 0}</div>
          </div>
          <div className="stat-card">
            <div className="stat-label">Recovery Eligible</div>
            <div className="stat-value">{overview?.available_recovery_records ?? 0}</div>
          </div>
          <div className="stat-card">
            <div className="stat-label">Recovery Requests</div>
            <div className="stat-value">{overview?.total_recovery_requests ?? 0}</div>
          </div>
          <div className="stat-card">
            <div className="stat-label" style={{ color: 'var(--accent-green)' }}>Successful</div>
            <div className="stat-value" style={{ color: 'var(--accent-green)' }}>{overview?.successful_recoveries ?? 0}</div>
          </div>
          <div className="stat-card">
            <div className="stat-label" style={{ color: 'var(--accent-red)' }}>Failed</div>
            <div className="stat-value" style={{ color: 'var(--accent-red)' }}>{overview?.failed_recoveries ?? 0}</div>
          </div>
        </div>

        {tab === 'overview' && <ArchitectureDiagram mode="recovery" />}

        {tab === 'explorer' && (
          <div className="card">
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '0.9rem', gap: '0.75rem', flexWrap: 'wrap' }}>
              <h3 style={{ fontSize: '1rem' }}>Encrypted File Explorer (Content Remains Encrypted)</h3>
              <div style={{ display: 'flex', gap: '0.5rem' }}>
                <input
                  className="input"
                  style={{ width: '260px' }}
                  placeholder="Search filename, UUID, path..."
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                />
                <button className="btn btn-red" disabled={selectedIds.length === 0} onClick={() => setTab('emergency')}>
                  Recover Selected ({selectedIds.length})
                </button>
              </div>
            </div>

            <div className="table-wrap">
              <table className="sbem-table">
                <thead>
                  <tr>
                    <th>Select</th>
                    <th>File Name</th>
                    <th>Size</th>
                    <th>Type</th>
                    <th>Batch</th>
                    <th>Encryption</th>
                    <th>Backup Date</th>
                    <th>Inspect</th>
                  </tr>
                </thead>
                <tbody>
                  {files.map((f) => (
                    <tr key={f.id}>
                      <td>
                        <input
                          type="checkbox"
                          checked={selectedIds.includes(f.id)}
                          onChange={() => toggleSelect(f.id)}
                        />
                      </td>
                      <td>
                        <div><strong>{f.original_name}</strong></div>
                        <div className="mono" style={{ fontSize: '0.72rem', color: 'var(--text-secondary)' }}>{f.relative_path}</div>
                      </td>
                      <td>{formatBytes(f.original_size)}</td>
                      <td>{f.mime_type}</td>
                      <td className="mono" style={{ fontSize: '0.74rem' }}>{f.backup_batch_uuid}</td>
                      <td><span className="badge badge-blue"><Lock size={11} /> 2-STAGE AES-GCM</span></td>
                      <td style={{ fontSize: '0.76rem' }}>{new Date(f.backup_date).toLocaleString()}</td>
                      <td>
                        <button className="btn btn-ghost" onClick={() => inspectFile(f.id)}>Details</button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            {inspectedFile && (
              <div style={{ marginTop: '1rem', padding: '1rem', borderRadius: '8px', background: 'var(--bg-navy-950)', border: '1px solid var(--border-navy)' }}>
                <h4 style={{ fontSize: '0.92rem', marginBottom: '0.5rem', color: 'var(--accent-cyan)' }}>
                  Cryptographic Record: {inspectedFile.original_name} ({inspectedFile.file_uuid})
                </h4>
                <pre className="mono" style={{ fontSize: '0.75rem', overflowX: 'auto', color: 'var(--text-secondary)' }}>
                  {JSON.stringify(inspectedFile, null, 2)}
                </pre>
              </div>
            )}
          </div>
        )}

        {tab === 'emergency' && (
          <div className="card" style={{ borderColor: 'rgba(239, 68, 68, 0.5)' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem', marginBottom: '0.9rem' }}>
              <ShieldAlert size={22} style={{ color: 'var(--accent-red)' }} />
              <h3 style={{ fontSize: '1.08rem', color: '#fca5a5' }}>INITIATE EMERGENCY RECOVERY</h3>
            </div>
            <p style={{ fontSize: '0.82rem', color: 'var(--text-secondary)', marginBottom: '1rem' }}>
              Selected files ({selectedIds.length}) will be decrypted in two stages, verified against their original SHA-256 hashes, and atomically written to the destination directory. Encrypted database records will NOT be modified or deleted.
            </p>
            <form onSubmit={handleInitiateRecovery} style={{ display: 'flex', flexDirection: 'column', gap: '0.85rem', maxWidth: '640px' }}>
              <div>
                <label style={{ display: 'block', fontSize: '0.78rem', color: 'var(--text-secondary)', marginBottom: '0.3rem' }}>
                  Emergency Reason (audited, min 10 chars)
                </label>
                <textarea
                  className="textarea"
                  rows={2}
                  required
                  minLength={10}
                  value={emergencyReason}
                  onChange={(e) => setEmergencyReason(e.target.value)}
                  placeholder="e.g., Ransomware incident on primary file server — restoring HR payroll archive"
                />
              </div>
              <div>
                <label style={{ display: 'block', fontSize: '0.78rem', color: 'var(--text-secondary)', marginBottom: '0.3rem' }}>
                  Restoration Destination Directory
                </label>
                <input
                  className="input"
                  required
                  value={destinationDir}
                  onChange={(e) => setDestinationDir(e.target.value)}
                />
              </div>
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '0.75rem' }}>
                <div>
                  <label style={{ display: 'block', fontSize: '0.78rem', color: 'var(--text-secondary)', marginBottom: '0.3rem' }}>
                    Stage 2 Private Key Passphrase (Outer)
                  </label>
                  <input
                    className="input"
                    type="password"
                    required
                    value={stage2Passphrase}
                    onChange={(e) => setStage2Passphrase(e.target.value)}
                  />
                </div>
                <div>
                  <label style={{ display: 'block', fontSize: '0.78rem', color: 'var(--text-secondary)', marginBottom: '0.3rem' }}>
                    Stage 1 Private Key Passphrase (Inner)
                  </label>
                  <input
                    className="input"
                    type="password"
                    required
                    value={stage1Passphrase}
                    onChange={(e) => setStage1Passphrase(e.target.value)}
                  />
                </div>
              </div>
              <div>
                <label style={{ display: 'block', fontSize: '0.78rem', color: '#fca5a5', marginBottom: '0.3rem' }}>
                  Type <code className="mono">CONFIRM EMERGENCY RECOVERY</code> to authorize
                </label>
                <input
                  className="input"
                  required
                  value={confirmationPhrase}
                  onChange={(e) => setConfirmationPhrase(e.target.value)}
                  placeholder="CONFIRM EMERGENCY RECOVERY"
                />
              </div>
              <button className="btn btn-red" type="submit" disabled={busy || selectedIds.length === 0}>
                <AlertTriangle size={16} />
                {busy ? 'Decrypting & Verifying...' : `INITIATE EMERGENCY RECOVERY (${selectedIds.length} files)`}
              </button>
            </form>
          </div>
        )}

        {tab === 'history' && (
          <div className="card">
            <h3 style={{ fontSize: '1rem', marginBottom: '0.85rem' }}>Emergency Recovery History & Reports</h3>
            <div className="table-wrap">
              <table className="sbem-table">
                <thead>
                  <tr>
                    <th>Request UUID</th>
                    <th>Reason</th>
                    <th>Destination</th>
                    <th>Status</th>
                    <th>Succeeded / Total</th>
                    <th>Timestamp</th>
                  </tr>
                </thead>
                <tbody>
                  {requests.map((r) => (
                    <tr
                      key={r.id}
                      style={{ cursor: 'pointer' }}
                      onClick={async () => {
                        const rep = await apiFetch<any>('recovery', `/api/recovery/requests/${r.request_uuid}`);
                        setSelectedReport(rep);
                      }}
                    >
                      <td className="mono">{r.request_uuid}</td>
                      <td>{r.emergency_reason}</td>
                      <td className="mono" style={{ fontSize: '0.75rem' }}>{r.destination_dir}</td>
                      <td><span className={r.status === 'COMPLETED' ? 'badge badge-green' : 'badge badge-red'}>{r.status}</span></td>
                      <td>{r.succeeded_files} / {r.total_files}</td>
                      <td style={{ fontSize: '0.76rem' }}>{new Date(r.created_at).toLocaleString()}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            {selectedReport && (
              <div style={{ marginTop: '1rem', padding: '1rem', borderRadius: '8px', background: 'var(--bg-navy-950)', border: '1px solid var(--border-navy)' }}>
                <h4 style={{ fontSize: '0.92rem', marginBottom: '0.5rem', color: 'var(--accent-green)' }}>
                  Detailed Recovery Report — {selectedReport.request.request_uuid}
                </h4>
                <pre className="mono" style={{ fontSize: '0.75rem', overflowX: 'auto', color: 'var(--text-secondary)' }}>
                  {JSON.stringify(selectedReport, null, 2)}
                </pre>
              </div>
            )}
          </div>
        )}

        {tab === 'audit' && (
          <div className="card">
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '0.85rem' }}>
              <h3 style={{ fontSize: '1rem' }}>System-Wide Tamper-Evident Audit Trail</h3>
              <button className="btn btn-cyan" onClick={handleVerifyAuditChain}>
                <ShieldCheck size={15} /> Verify Hash Chain
              </button>
            </div>
            {chainStatus && (
              <div className="card" style={{ marginBottom: '0.85rem', borderColor: chainStatus.chain_valid ? '#10b981' : '#ef4444' }}>
                {chainStatus.chain_valid
                  ? `Audit hash chain VALID across ${chainStatus.entries_checked} entries.`
                  : `Audit hash chain BROKEN!`}
              </div>
            )}
            <div className="table-wrap">
              <table className="sbem-table">
                <thead>
                  <tr>
                    <th>Program</th>
                    <th>Timestamp</th>
                    <th>Actor</th>
                    <th>Action</th>
                    <th>Status</th>
                    <th>Entry Hash</th>
                  </tr>
                </thead>
                <tbody>
                  {auditLogs.map((a) => (
                    <tr key={a.id}>
                      <td><span className={a.program === 'PROGRAM_1' ? 'badge badge-blue' : 'badge badge-red'}>{a.program}</span></td>
                      <td style={{ fontSize: '0.75rem' }}>{new Date(a.created_at).toLocaleString()}</td>
                      <td>{a.actor_username}</td>
                      <td className="mono">{a.action}</td>
                      <td>{a.status === 'SUCCESS' || a.status === 'COMPLETED' ? <CheckCircle2 size={15} color="#10b981" /> : <XCircle size={15} color="#ef4444" />}</td>
                      <td className="mono" style={{ fontSize: '0.72rem' }}>{a.entry_hash.slice(0, 18)}...</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </main>
    </div>
  );
};
