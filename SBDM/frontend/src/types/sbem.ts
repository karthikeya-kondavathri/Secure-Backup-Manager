export type AppProgramMode = 'ingestion' | 'recovery';

export interface UserInfo {
  id: number;
  username: string;
  email: string;
  full_name: string;
  role: string;
  permissions: string[];
}

export interface IngestionOverview {
  total_discovered: number;
  verified_files: number;
  failed_files: number;
  encrypted_files: number;
  stored_files: number;
  total_encrypted_bytes: number;
  active_servers: number;
}

export interface SourceServer {
  id: number;
  name: string;
  protocol: 'local' | 'sftp' | 'smb' | 'https';
  host: string;
  port: number | null;
  username: string | null;
  base_path: string;
  verify_tls: boolean;
  status: string;
  last_tested_at: string | null;
  last_error: string | null;
}

export interface BackupBatch {
  id: number;
  batch_uuid: string;
  source_server_id: number;
  status: string;
  total_discovered: number;
  verified_count: number;
  failed_count: number;
  encrypted_count: number;
  stored_count: number;
  total_encrypted_bytes: number;
  started_at: string;
  completed_at: string | null;
  error_summary: string | null;
}

export interface BackupFileRecord {
  id: number;
  file_uuid: string;
  batch_id: number;
  source_server_id: number;
  original_name: string;
  relative_path: string;
  file_extension: string;
  mime_type: string;
  original_size: number;
  sha256_hash: string | null;
  status: string;
  is_duplicate: boolean;
  failure_reason: string | null;
  discovered_at: string;
  verified_at: string | null;
  encrypted_at: string | null;
  stored_at: string | null;
}

export interface RecoveryOverview {
  total_encrypted_files: number;
  available_recovery_records: number;
  total_recovery_requests: number;
  successful_recoveries: number;
  failed_recoveries: number;
  last_recovery_at: string | null;
  last_recovery_status: string | null;
}

export interface EncryptedExplorerItem {
  id: number;
  file_uuid: string;
  original_name: string;
  relative_path: string;
  original_size: number;
  mime_type: string;
  file_extension: string;
  sha256_hash: string;
  backup_date: string;
  verification_status: string;
  encryption_status: string;
  backup_batch_uuid: string;
  package_uuid: string;
  package_size_bytes: number;
  storage_backend: string;
  recovery_eligible: boolean;
}

export interface RecoveryRequestItem {
  id: number;
  request_uuid: string;
  requested_by: number;
  emergency_reason: string;
  destination_dir: string;
  status: string;
  total_files: number;
  succeeded_files: number;
  failed_files: number;
  created_at: string;
  completed_at: string | null;
}

export interface AuditLogItem {
  id: number;
  program: string;
  actor_username: string;
  action: string;
  resource_type: string;
  resource_id: string;
  status: string;
  ip_address: string;
  details_json: string;
  prev_hash: string;
  entry_hash: string;
  created_at: string;
}
