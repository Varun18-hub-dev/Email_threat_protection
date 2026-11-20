'use client';

import React, { useEffect, useState } from 'react';
import { 
  Settings as SettingsIcon, 
  Server, 
  Trash2, 
  RefreshCw, 
  Key, 
  CheckCircle, 
  AlertTriangle, 
  Upload, 
  ExternalLink 
} from 'lucide-react';
import { getAccounts, triggerAccountSync, disconnectAccount, uploadEMLFile } from '@/lib/api';

export default function SettingsPage() {
  const [accounts, setAccounts] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [syncingId, setSyncingId] = useState<number | null>(null);
  const [uploading, setUploading] = useState(false);
  const [uploadMessage, setUploadMessage] = useState<string | null>(null);
  const [oauthStatus, setOauthStatus] = useState<{ type: 'success' | 'error'; message: string } | null>(null);

  const loadAccounts = async () => {
    try {
      setLoading(true);
      const data = await getAccounts();
      setAccounts(data);
    } catch (err) {
      console.error('Failed to load accounts:', err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadAccounts();
    if (typeof window !== 'undefined') {
      const params = new URLSearchParams(window.location.search);
      const connected = params.get('connected');
      const err = params.get('error');
      if (connected === 'gmail') {
        setOauthStatus({
          type: 'success',
          message: 'Google Workspace / Gmail account successfully connected! Incremental synchronization scheduled.'
        });
      } else if (connected === 'microsoft') {
        setOauthStatus({
          type: 'success',
          message: 'Microsoft 365 account successfully connected! Delta queries scheduled.'
        });
      } else if (err) {
        setOauthStatus({
          type: 'error',
          message: `OAuth authorization issue: ${err === 'access_denied' ? 'Access was denied or cancelled in the consent screen.' : err}`
        });
      }
    }
  }, []);

  const handleSync = async (accountId: number) => {
    try {
      setSyncingId(accountId);
      await triggerAccountSync(accountId);
      await loadAccounts();
    } catch (err: any) {
      alert(`Sync failed: ${err.message}`);
    } finally {
      setSyncingId(null);
    }
  };

  const handleDisconnect = async (accountId: number, email: string) => {
    if (!confirm(`Are you sure you want to disconnect mailbox ${email}?`)) return;
    try {
      await disconnectAccount(accountId);
      await loadAccounts();
    } catch (err: any) {
      alert(`Disconnect failed: ${err.message}`);
    }
  };

  const handleFileUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;

    try {
      setUploading(true);
      setUploadMessage(null);
      const res = await uploadEMLFile(file);
      setUploadMessage(`Successfully parsed & processed "${file.name}" (Risk Level: ${res.threat_level.toUpperCase()})`);
      await loadAccounts();
    } catch (err: any) {
      alert(`Upload error: ${err.message}`);
    } finally {
      setUploading(false);
    }
  };

  const rawApiBase = process.env.NEXT_PUBLIC_API_URL || 'http://localhost:8000';
  const apiBase = rawApiBase.replace(/\/api\/v1\/?$/, '').replace(/\/+$/, '');

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold text-slate-100 flex items-center gap-2">
          <SettingsIcon className="w-5 h-5 text-cyan-400" />
          <span>Mailbox Integration & Monitoring Settings</span>
        </h1>
        <p className="text-xs text-slate-400">
          Configure Gmail / Microsoft 365 OAuth 2.0 connectors, scheduled sync frequency, and offline EML sandbox feeds
        </p>
      </div>

      {oauthStatus && (
        <div className={`p-3 text-xs rounded-lg flex items-center justify-between border ${
          oauthStatus.type === 'success'
            ? 'bg-emerald-950/60 border-emerald-800 text-emerald-300'
            : 'bg-red-950/60 border-red-800 text-red-300'
        }`}>
          <span>{oauthStatus.message}</span>
          <button onClick={() => setOauthStatus(null)} className="text-slate-400 hover:text-white">✕</button>
        </div>
      )}

      {uploadMessage && (
        <div className="p-3 bg-emerald-950/60 border border-emerald-800 text-emerald-300 text-xs rounded-lg flex items-center justify-between">
          <span>{uploadMessage}</span>
          <button onClick={() => setUploadMessage(null)} className="text-slate-400 hover:text-white">✕</button>
        </div>
      )}

      {/* Connect Mailbox Cards */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-5">
        {/* Gmail OAuth */}
        <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-5 shadow-sm space-y-3 flex flex-col justify-between">
          <div className="space-y-2">
            <div className="flex items-center gap-2">
              <div className="w-8 h-8 rounded-lg bg-red-500/10 border border-red-500/30 flex items-center justify-center text-red-400 font-bold text-sm">
                G
              </div>
              <div>
                <h3 className="text-sm font-bold text-slate-100">Google Workspace / Gmail</h3>
                <span className="text-[10px] text-slate-400 font-mono">Official OAuth 2.0 API</span>
              </div>
            </div>
            <p className="text-xs text-slate-400 leading-relaxed">
              Incremental scan via Gmail History API with least-privilege <code className="text-cyan-400">gmail.readonly</code> scope.
            </p>
          </div>

          <a
            href={`${apiBase}/api/v1/auth/google/authorize`}
            className="w-full py-2 px-3 rounded-lg bg-red-600/20 hover:bg-red-600/30 border border-red-500/40 text-red-300 text-xs font-semibold flex items-center justify-center gap-2 transition-all"
          >
            <span>Authorize Google Mailbox</span>
            <ExternalLink className="w-3.5 h-3.5" />
          </a>
        </div>

        {/* Microsoft 365 OAuth */}
        <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-5 shadow-sm space-y-3 flex flex-col justify-between">
          <div className="space-y-2">
            <div className="flex items-center gap-2">
              <div className="w-8 h-8 rounded-lg bg-blue-500/10 border border-blue-500/30 flex items-center justify-center text-blue-400 font-bold text-sm">
                M
              </div>
              <div>
                <h3 className="text-sm font-bold text-slate-100">Microsoft 365 / Graph</h3>
                <span className="text-[10px] text-slate-400 font-mono">Azure AD / Entra ID</span>
              </div>
            </div>
            <p className="text-xs text-slate-400 leading-relaxed">
              Delta queries for inbox messages, MIME RFC822 raw parsing, and authorized quarantine folder moves.
            </p>
          </div>

          <a
            href={`${apiBase}/api/v1/auth/microsoft/authorize`}
            className="w-full py-2 px-3 rounded-lg bg-blue-600/20 hover:bg-blue-600/30 border border-blue-500/40 text-blue-300 text-xs font-semibold flex items-center justify-center gap-2 transition-all"
          >
            <span>Authorize Microsoft 365</span>
            <ExternalLink className="w-3.5 h-3.5" />
          </a>
        </div>

        {/* EML File Intake Sandbox */}
        <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-5 shadow-sm space-y-3 flex flex-col justify-between">
          <div className="space-y-2">
            <div className="flex items-center gap-2">
              <div className="w-8 h-8 rounded-lg bg-cyan-500/10 border border-cyan-500/30 flex items-center justify-center text-cyan-400 font-bold text-sm">
                EML
              </div>
              <div>
                <h3 className="text-sm font-bold text-slate-100">Offline EML Intake</h3>
                <span className="text-[10px] text-slate-400 font-mono">Air-gapped & Testing</span>
              </div>
            </div>
            <p className="text-xs text-slate-400 leading-relaxed">
              Ingest raw RFC822 EML files immediately for repeatable testing and sandboxed forensic analysis without live credentials.
            </p>
          </div>

          <label className="cursor-pointer w-full py-2 px-3 rounded-lg bg-cyan-600/20 hover:bg-cyan-600/30 border border-cyan-500/40 text-cyan-300 text-xs font-semibold flex items-center justify-center gap-2 transition-all">
            <Upload className="w-3.5 h-3.5" />
            <span>{uploading ? 'Analyzing...' : 'Ingest Sample EML File'}</span>
            <input
              type="file"
              accept=".eml,.msg,.txt"
              className="hidden"
              onChange={handleFileUpload}
              disabled={uploading}
            />
          </label>
        </div>
      </div>

      {/* Connected Accounts Table */}
      <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-5 shadow-sm space-y-4">
        <div className="flex items-center justify-between">
          <div>
            <h3 className="text-sm font-bold text-slate-100">Active Connected Mailboxes</h3>
            <p className="text-xs text-slate-400">
              Managed mailboxes currently monitored by the background scheduled worker
            </p>
          </div>
          <button
            onClick={loadAccounts}
            className="p-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300"
          >
            <RefreshCw className="w-3.5 h-3.5" />
          </button>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-950/70 border-b border-slate-800 text-slate-400 uppercase font-mono tracking-wider">
              <tr>
                <th className="py-3 px-4">Account / Mailbox</th>
                <th className="py-3 px-4">Provider</th>
                <th className="py-3 px-4">Mode</th>
                <th className="py-3 px-4">Sync Frequency</th>
                <th className="py-3 px-4">Status</th>
                <th className="py-3 px-4">Last Synced</th>
                <th className="py-3 px-4">Next Scan</th>
                <th className="py-3 px-4 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {accounts.map((acc) => (
                <tr key={acc.id} className="hover:bg-slate-800/40">
                  <td className="py-3.5 px-4 font-semibold text-slate-200">
                    <div>{acc.account_name}</div>
                    <div className="text-[11px] font-mono text-slate-400 font-normal">{acc.email_address}</div>
                  </td>
                  <td className="py-3.5 px-4 whitespace-nowrap">
                    <span className="uppercase text-[10px] font-mono px-2 py-0.5 rounded bg-slate-800 text-slate-300">
                      {acc.provider}
                    </span>
                  </td>
                  <td className="py-3.5 px-4 whitespace-nowrap">
                    {acc.is_demo ? (
                      <span className="text-[10px] bg-purple-950 text-purple-300 border border-purple-800 px-2 py-0.5 rounded font-mono font-bold">
                        DEMO FIXTURE
                      </span>
                    ) : (
                      <span className="text-[10px] bg-blue-950 text-blue-300 border border-blue-800 px-2 py-0.5 rounded font-mono font-bold">
                        LIVE OAUTH
                      </span>
                    )}
                  </td>
                  <td className="py-3.5 px-4 font-mono text-slate-300 whitespace-nowrap">
                    Every {acc.scan_frequency_minutes} mins
                  </td>
                  <td className="py-3.5 px-4 whitespace-nowrap">
                    <span className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded text-[11px] font-mono capitalize ${
                      acc.sync_status === 'syncing' ? 'bg-amber-950 text-amber-300 border border-amber-800 animate-pulse' :
                      acc.error_message ? 'bg-red-950 text-red-300 border border-red-800' :
                      'bg-emerald-950 text-emerald-300 border border-emerald-800'
                    }`}>
                      <span className="w-1.5 h-1.5 rounded-full bg-current" />
                      <span>{acc.sync_status}</span>
                    </span>
                  </td>
                  <td className="py-3.5 px-4 font-mono text-slate-400 whitespace-nowrap">
                    {acc.last_synced_at ? new Date(acc.last_synced_at).toLocaleString() : 'Pending first scan'}
                  </td>
                  <td className="py-3.5 px-4 font-mono text-cyan-400 whitespace-nowrap">
                    {acc.next_scheduled_scan ? new Date(acc.next_scheduled_scan).toLocaleTimeString() : 'N/A'}
                  </td>
                  <td className="py-3.5 px-4 text-right whitespace-nowrap">
                    <div className="inline-flex items-center gap-2">
                      <button
                        onClick={() => handleSync(acc.id)}
                        disabled={syncingId === acc.id}
                        className="px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 text-cyan-300 font-semibold disabled:opacity-50"
                        title="Force sync now"
                      >
                        {syncingId === acc.id ? 'Syncing...' : 'Sync'}
                      </button>
                      <button
                        onClick={() => handleDisconnect(acc.id, acc.email_address)}
                        className="p-1 rounded bg-red-950/50 hover:bg-red-900/60 text-red-400 border border-red-800/50"
                        title="Disconnect mailbox"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
