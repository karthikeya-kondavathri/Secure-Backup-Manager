import React, { useState } from 'react';
import {
  Server,
  ShieldCheck,
  Lock,
  FileJson,
  Layers,
  Database,
  AlertTriangle,
  KeyRound,
  FolderCheck,
  ArrowRight,
  Info,
} from 'lucide-react';
import type { AppProgramMode } from '../types/sbem';

interface Props {
  mode: AppProgramMode;
}

const INGESTION_STAGES = [
  {
    id: 'server',
    title: '1. Source Server',
    color: '#94a3b8',
    icon: Server,
    summary: 'SFTP, SMB, HTTPS, or Local directory streamed in 1 MiB chunks without loading files into RAM.',
    detail: 'Credentials encrypted at rest via Fernet. Path-traversal sanitization blocks unsafe relative paths.',
  },
  {
    id: 'verify',
    title: '2. File Verification',
    color: '#06b6d4',
    icon: ShieldCheck,
    summary: '9-point verification: existence, readability, size, magic/MIME, corruption, SHA-256, duplicate, permissions.',
    detail: 'Corrupted PDFs/ZIPs/JSON/images or 0-byte files are rejected (FAILED) and never encrypted.',
  },
  {
    id: 'stage1',
    title: '3. Stage 1 Encryption',
    color: '#3b82f6',
    icon: Lock,
    summary: 'Random 256-bit DEK_1 + 96-bit nonce. Streaming AES-256-GCM; DEK_1 wrapped with Stage 1 RSA-4096 Public Key.',
    detail: 'Program 1 has ZERO access to private keys. Each chunk binds file_id | chunk_index | is_final in GCM AAD.',
  },
  {
    id: 'metadata',
    title: '4. Verified Metadata',
    color: '#06b6d4',
    icon: FileJson,
    summary: 'Versioned JSON (v1.0) with file UUID, name, path, MIME, size, SHA-256, timestamps, key IDs, batch ID.',
    detail: 'Never contains passwords, private keys, or plaintext AES keys. SHA-256 of metadata is recorded in DB.',
  },
  {
    id: 'stage2',
    title: '5. Stage 2 Encryption',
    color: '#3b82f6',
    icon: Layers,
    summary: 'Packages Stage 1 ciphertext + Verified Metadata and encrypts again with independent DEK_2 + Stage 2 Public Key.',
    detail: 'Separate RSA-4096 keypair from Stage 1 ensures independent trust boundaries between outer and inner layers.',
  },
  {
    id: 'db',
    title: '6. Atomic MySQL Storage',
    color: '#10b981',
    icon: Database,
    summary: 'Doubly encrypted package stored in MySQL LONGBLOB (<=16 MiB) or encrypted object store with DB reference.',
    detail: 'Full SQL transaction guarantees atomic commit of BackupFile, VerificationLog, EncryptionRecord, and EncryptedPackage.',
  },
];

const RECOVERY_STAGES = [
  {
    id: 'db-read',
    title: '1. Immutable DB Read',
    color: '#10b981',
    icon: Database,
    summary: 'Program 2 reads ONLY selected encrypted packages from MySQL without modifying or deleting them.',
    detail: 'No automatic or background decryption exists. Explorer displays metadata only without decrypting content.',
  },
  {
    id: 'auth',
    title: '2. Emergency Auth',
    color: '#ef4444',
    icon: AlertTriangle,
    summary: 'Argon2id login, RBAC recovery:initiate check, emergency reason, confirmation phrase, and key passphrases.',
    detail: 'Every recovery initiation is rate-limited and recorded in the SHA-256 hash-chained audit trail.',
  },
  {
    id: 's2-dec',
    title: '3. Outer Layer Decrypt',
    color: '#3b82f6',
    icon: KeyRound,
    summary: 'Stage 2 RSA-4096 Private Key unwraps DEK_2; AES-256-GCM verifies outer tag and extracts Stage 1 + Metadata.',
    detail: 'Metadata SHA-256 is verified against DB record to detect any metadata tampering before inner decryption.',
  },
  {
    id: 's1-dec',
    title: '4. Inner Layer Decrypt',
    color: '#3b82f6',
    icon: Lock,
    summary: 'Stage 1 RSA-4096 Private Key unwraps DEK_1; AES-256-GCM decrypts and authenticates original file chunks.',
    detail: 'If any chunk GCM tag fails, decryption aborts immediately and no output file is produced.',
  },
  {
    id: 'verify-out',
    title: '5. Integrity Check',
    color: '#06b6d4',
    icon: ShieldCheck,
    summary: 'Recomputes SHA-256 and byte size of decrypted file and compares against original verified DB values.',
    detail: 'Recovery is marked RESTORED only when cryptographic tags, metadata, size, and SHA-256 all match.',
  },
  {
    id: 'restore',
    title: '6. Atomic Restoration',
    color: '#10b981',
    icon: FolderCheck,
    summary: 'Writes via temp file + atomic rename to destination directory, preserving folder structure without overwriting.',
    detail: 'Original doubly encrypted package in MySQL remains untouched and encrypted.',
  },
];

export const ArchitectureDiagram: React.FC<Props> = ({ mode }) => {
  const stages = mode === 'ingestion' ? INGESTION_STAGES : RECOVERY_STAGES;
  const [selectedId, setSelectedId] = useState<string>(stages[0].id);
  const activeStage = stages.find((s) => s.id === selectedId) || stages[0];

  return (
    <div className="card" style={{ marginBottom: '1.5rem' }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.5rem' }}>
        <div>
          <span className={mode === 'ingestion' ? 'badge badge-blue' : 'badge badge-red'}>
            {mode === 'ingestion' ? 'PROGRAM 1 ARCHITECTURE' : 'PROGRAM 2 EMERGENCY ARCHITECTURE'}
          </span>
          <h2 style={{ fontSize: '1.05rem', marginTop: '0.4rem' }}>
            {mode === 'ingestion'
              ? 'Server → File Verification → Stage 1 Encryption → Metadata → Stage 2 Encryption → MySQL'
              : 'MySQL (Immutable) → Emergency Auth → Outer Decrypt → Inner Decrypt → Verify → Atomic Restore'}
          </h2>
        </div>
        <span style={{ fontSize: '0.78rem', color: 'var(--text-secondary)', display: 'flex', alignItems: 'center', gap: '0.35rem' }}>
          <Info size={14} /> Click any stage to inspect cryptographic guarantees
        </span>
      </div>

      <div className="pipeline-flow">
        {stages.map((st, idx) => {
          const Icon = st.icon;
          const isSelected = st.id === activeStage.id;
          return (
            <button
              key={st.id}
              type="button"
              onClick={() => setSelectedId(st.id)}
              className="pipeline-step"
              style={{
                textAlign: 'left',
                cursor: 'pointer',
                borderColor: isSelected ? st.color : 'var(--border-navy)',
                boxShadow: isSelected ? `0 0 0 1px ${st.color}` : 'none',
                color: 'var(--text-primary)',
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '0.45rem' }}>
                <Icon size={18} style={{ color: st.color }} />
                {idx < stages.length - 1 && <ArrowRight size={14} style={{ color: 'var(--text-secondary)' }} />}
              </div>
              <div style={{ fontSize: '0.84rem', fontWeight: 600, marginBottom: '0.25rem' }}>{st.title}</div>
              <div style={{ fontSize: '0.73rem', color: 'var(--text-secondary)' }}>{st.summary}</div>
            </button>
          );
        })}
      </div>

      <div
        style={{
          marginTop: '0.9rem',
          padding: '0.75rem 1rem',
          borderRadius: '8px',
          background: 'rgba(15, 29, 56, 0.8)',
          border: `1px solid ${activeStage.color}55`,
          fontSize: '0.82rem',
        }}
      >
        <strong style={{ color: activeStage.color }}>{activeStage.title}:</strong>{' '}
        <span style={{ color: 'var(--text-primary)' }}>{activeStage.detail}</span>
      </div>
    </div>
  );
};
