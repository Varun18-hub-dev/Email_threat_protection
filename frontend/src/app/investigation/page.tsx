'use client';

import React, { useEffect, useState } from 'react';
import Link from 'next/link';
import { 
  Search, 
  Filter, 
  Mail, 
  ExternalLink, 
  ShieldAlert, 
  RefreshCw,
  Upload
} from 'lucide-react';
import { getEmails, uploadEMLFile } from '@/lib/api';
import { ThreatBadge } from '@/components/ThreatBadge';

export default function InvestigationListPage() {
  const [emails, setEmails] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [threatFilter, setThreatFilter] = useState('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [uploading, setUploading] = useState(false);
  const [uploadSuccess, setUploadSuccess] = useState<string | null>(null);

  const fetchEmails = async () => {
    try {
      setLoading(true);
      const data = await getEmails({
        threat_level: threatFilter,
        search: searchQuery
      });
      setEmails(data);
    } catch (err) {
      console.error('Failed to fetch emails:', err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchEmails();
  }, [threatFilter]);

  const handleSearchSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    fetchEmails();
  };

  const handleFileUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;

    try {
      setUploading(true);
      setUploadSuccess(null);
      const result = await uploadEMLFile(file);
      setUploadSuccess(`Successfully ingested "${file.name}" (ID #${result.id})`);
      await fetchEmails();
    } catch (err: any) {
      alert(`Upload error: ${err.message}`);
    } finally {
      setUploading(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-slate-100 flex items-center gap-2">
            <Mail className="w-5 h-5 text-cyan-400" />
            <span>Email Forensic Investigations</span>
          </h1>
          <p className="text-xs text-slate-400">
            Query normalized mailbox messages, inspect BERT probabilities and forensic indicators
          </p>
        </div>

        {/* EML File Upload Quick Action */}
        <div className="flex items-center gap-3">
          <label className="cursor-pointer px-3.5 py-2 rounded-lg bg-blue-600/20 hover:bg-blue-600/30 border border-blue-500/40 text-cyan-300 text-xs font-semibold flex items-center gap-2 transition-all shadow-sm">
            <Upload className="w-4 h-4" />
            <span>{uploading ? 'Analyzing EML...' : 'Upload Raw EML'}</span>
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

      {uploadSuccess && (
        <div className="p-3 bg-emerald-950/60 border border-emerald-800 text-emerald-300 text-xs rounded-lg flex items-center justify-between">
          <span>{uploadSuccess}</span>
          <button onClick={() => setUploadSuccess(null)} className="text-slate-400 hover:text-white">✕</button>
        </div>
      )}

      {/* Filter and Search Bar */}
      <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-4 flex flex-col md:flex-row gap-3 items-stretch md:items-center justify-between shadow-sm">
        <form onSubmit={handleSearchSubmit} className="flex-1 relative">
          <Search className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search by subject, sender name, or sender email address..."
            className="w-full bg-slate-950 border border-slate-800 rounded-lg pl-9 pr-4 py-2 text-xs text-slate-200 placeholder:text-slate-500 focus:outline-none focus:border-cyan-500"
          />
        </form>

        <div className="flex items-center gap-2 flex-wrap">
          <div className="flex items-center gap-1.5 text-xs text-slate-400 font-medium">
            <Filter className="w-3.5 h-3.5" />
            <span>Threat Tier:</span>
          </div>
          {['all', 'critical', 'high', 'medium', 'low', 'safe'].map((lvl) => (
            <button
              key={lvl}
              onClick={() => setThreatFilter(lvl)}
              className={`px-2.5 py-1 rounded-lg text-xs font-medium capitalize transition-all ${
                threatFilter === lvl
                  ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/40 shadow-sm'
                  : 'bg-slate-950 text-slate-400 border border-slate-800 hover:text-slate-200'
              }`}
            >
              {lvl}
            </button>
          ))}
          <button
            onClick={fetchEmails}
            className="p-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 ml-1"
            title="Refresh email list"
          >
            <RefreshCw className="w-3.5 h-3.5" />
          </button>
        </div>
      </div>

      {/* Emails Table */}
      <div className="bg-slate-900/80 border border-slate-800 rounded-xl shadow-sm overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-950/70 border-b border-slate-800 text-slate-400 uppercase font-mono tracking-wider">
              <tr>
                <th className="py-3 px-4">Threat Risk</th>
                <th className="py-3 px-4">Subject</th>
                <th className="py-3 px-4">Sender</th>
                <th className="py-3 px-4">Auth Status</th>
                <th className="py-3 px-4">Originating IP</th>
                <th className="py-3 px-4">Received</th>
                <th className="py-3 px-4 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {loading ? (
                <tr>
                  <td colSpan={7} className="py-8 text-center text-slate-500">
                    <RefreshCw className="w-5 h-5 animate-spin mx-auto text-cyan-400 mb-2" />
                    <span>Loading forensic email inventory...</span>
                  </td>
                </tr>
              ) : emails.length > 0 ? (
                emails.map((email) => (
                  <tr key={email.id} className="hover:bg-slate-800/40 transition-colors">
                    <td className="py-3.5 px-4 whitespace-nowrap">
                      <div className="flex items-center gap-2">
                        <ThreatBadge level={email.threat_level} score={email.threat_score} />
                        {email.is_demo && (
                          <span className="px-1.5 py-0.5 rounded text-[10px] bg-purple-950 text-purple-300 border border-purple-800 font-mono font-bold">
                            DEMO
                          </span>
                        )}
                        {email.is_quarantined && (
                          <span className="px-1.5 py-0.5 rounded text-[10px] bg-red-950 text-red-400 border border-red-800 font-mono font-bold">
                            QUARANTINED
                          </span>
                        )}
                      </div>
                    </td>
                    <td className="py-3.5 px-4 max-w-xs font-semibold text-slate-100 truncate">
                      <Link href={`/investigation/${email.id}`} className="hover:text-cyan-400 transition-colors">
                        {email.subject || 'No Subject'}
                      </Link>
                      {email.threat_category && (
                        <div className="text-[11px] text-cyan-400/90 font-mono font-normal truncate mt-0.5">
                          {email.threat_category}
                        </div>
                      )}
                    </td>
                    <td className="py-3.5 px-4 max-w-xs text-slate-300 truncate">
                      <div className="truncate font-medium">{email.sender_name || email.sender_email}</div>
                      <div className="text-[11px] text-slate-500 truncate">{email.sender_email}</div>
                    </td>
                    <td className="py-3.5 px-4 whitespace-nowrap">
                      <div className="flex items-center gap-1 font-mono text-[11px]">
                        <span className={`px-1 rounded ${email.spf_result === 'pass' ? 'bg-emerald-950 text-emerald-300 border border-emerald-800' : 'bg-red-950 text-red-300 border border-red-800'}`}>
                          SPF:{email.spf_result || 'none'}
                        </span>
                        <span className={`px-1 rounded ${email.dkim_result === 'pass' ? 'bg-emerald-950 text-emerald-300 border border-emerald-800' : 'bg-slate-950 text-slate-400 border border-slate-800'}`}>
                          DKIM:{email.dkim_result || 'none'}
                        </span>
                      </div>
                    </td>
                    <td className="py-3.5 px-4 whitespace-nowrap font-mono text-slate-400">
                      {email.originating_ip || 'Internal/Private'}
                    </td>
                    <td className="py-3.5 px-4 whitespace-nowrap text-slate-400 font-mono">
                      {email.date_received ? new Date(email.date_received).toLocaleDateString() : 'N/A'}
                    </td>
                    <td className="py-3.5 px-4 text-right whitespace-nowrap">
                      <Link
                        href={`/investigation/${email.id}`}
                        className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-blue-600/20 hover:bg-blue-600/30 border border-blue-500/40 text-cyan-300 font-semibold transition-all"
                      >
                        <span>Investigate</span>
                        <ExternalLink className="w-3 h-3" />
                      </Link>
                    </td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan={7} className="py-8 text-center text-slate-500">
                    No emails found matching the current filters.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
