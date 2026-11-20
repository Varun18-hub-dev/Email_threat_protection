'use client';

import React, { useEffect, useState } from 'react';
import Link from 'next/link';
import { 
  AlertTriangle, 
  CheckCircle, 
  Clock, 
  ExternalLink, 
  ShieldAlert, 
  FileText, 
  User, 
  RefreshCw,
  History
} from 'lucide-react';
import { getCases, updateCase, getAuditLogs } from '@/lib/api';
import { ThreatBadge } from '@/components/ThreatBadge';

export default function CasesAndAlertsPage() {
  const [cases, setCases] = useState<any[]>([]);
  const [auditLogs, setAuditLogs] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [statusFilter, setStatusFilter] = useState('all');
  const [viewTab, setViewTab] = useState<'cases' | 'audit'>('cases');
  const [editingCaseId, setEditingCaseId] = useState<number | null>(null);
  const [notesInput, setNotesInput] = useState('');
  const [statusInput, setStatusInput] = useState('');

  const loadData = async () => {
    try {
      setLoading(true);
      const [casesData, logsData] = await Promise.all([
        getCases(statusFilter),
        getAuditLogs()
      ]);
      setCases(casesData);
      setAuditLogs(logsData);
    } catch (err) {
      console.error('Failed to load cases/audit data:', err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadData();
  }, [statusFilter]);

  const handleStartEdit = (c: any) => {
    setEditingCaseId(c.id);
    setNotesInput(c.analyst_notes || '');
    setStatusInput(c.status);
  };

  const handleSaveCase = async (caseId: number) => {
    try {
      await updateCase(caseId, {
        status: statusInput,
        analyst_notes: notesInput
      });
      setEditingCaseId(null);
      await loadData();
    } catch (err: any) {
      alert(`Error updating case: ${err.message}`);
    }
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-slate-100 flex items-center gap-2">
            <AlertTriangle className="w-5 h-5 text-amber-400" />
            <span>SOC Incident Cases & Audit Logs</span>
          </h1>
          <p className="text-xs text-slate-400">
            Triage auto-generated incident cases, track analyst notes, and inspect immutable audit actions
          </p>
        </div>

        {/* View Switcher */}
        <div className="flex items-center gap-1.5 p-1 bg-slate-900 border border-slate-800 rounded-lg text-xs font-semibold">
          <button
            onClick={() => setViewTab('cases')}
            className={`px-3 py-1.5 rounded-md transition-all ${
              viewTab === 'cases' ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/40 shadow-sm' : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            Incident Queue ({cases.length})
          </button>
          <button
            onClick={() => setViewTab('audit')}
            className={`px-3 py-1.5 rounded-md transition-all flex items-center gap-1.5 ${
              viewTab === 'audit' ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/40 shadow-sm' : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            <History className="w-3.5 h-3.5" />
            <span>Audit Trail</span>
          </button>
        </div>
      </div>

      {viewTab === 'cases' ? (
        <div className="space-y-4">
          {/* Status Filter Bar */}
          <div className="flex items-center gap-2 flex-wrap">
            <span className="text-xs text-slate-400 font-medium">Status:</span>
            {['all', 'open', 'in_investigation', 'quarantined', 'closed'].map((st) => (
              <button
                key={st}
                onClick={() => setStatusFilter(st)}
                className={`px-3 py-1 rounded-lg text-xs font-medium capitalize font-mono transition-all ${
                  statusFilter === st
                    ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/40 shadow-sm'
                    : 'bg-slate-900 text-slate-400 border border-slate-800 hover:text-slate-200'
                }`}
              >
                {st.replace('_', ' ')}
              </button>
            ))}
            <button
              onClick={loadData}
              className="p-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 ml-auto"
            >
              <RefreshCw className="w-3.5 h-3.5" />
            </button>
          </div>

          {/* Cases List */}
          <div className="space-y-3">
            {loading ? (
              <div className="text-center py-12 text-slate-500">
                <RefreshCw className="w-5 h-5 animate-spin mx-auto text-cyan-400 mb-2" />
                <span>Loading incident cases...</span>
              </div>
            ) : cases.length > 0 ? (
              cases.map((c) => (
                <div
                  key={c.id}
                  className="bg-slate-900/80 border border-slate-800 rounded-xl p-5 shadow-sm space-y-3"
                >
                  <div className="flex items-start justify-between gap-3 flex-wrap">
                    <div className="space-y-1">
                      <div className="flex items-center gap-2 flex-wrap">
                        <span className="text-xs font-mono font-bold text-slate-400">Case #{c.id}</span>
                        <ThreatBadge level={c.severity} />
                        <span className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold uppercase ${
                          c.status === 'open' ? 'bg-amber-950 text-amber-300 border border-amber-800' :
                          c.status === 'quarantined' ? 'bg-red-950 text-red-300 border border-red-800' :
                          c.status === 'closed' ? 'bg-emerald-950 text-emerald-300 border border-emerald-800' :
                          'bg-blue-950 text-blue-300 border border-blue-800'
                        }`}>
                          {c.status}
                        </span>
                      </div>
                      <h3 className="text-sm font-bold text-slate-100">
                        {c.title}
                      </h3>
                    </div>

                    <div className="flex items-center gap-2">
                      <Link
                        href={`/investigation/${c.email_id}`}
                        className="px-3 py-1.5 rounded-lg bg-blue-600/20 hover:bg-blue-600/30 border border-blue-500/40 text-cyan-300 text-xs font-semibold flex items-center gap-1 transition-all"
                      >
                        <span>Investigate Email</span>
                        <ExternalLink className="w-3 h-3" />
                      </Link>
                      {editingCaseId !== c.id && (
                        <button
                          onClick={() => handleStartEdit(c)}
                          className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-medium"
                        >
                          Update
                        </button>
                      )}
                    </div>
                  </div>

                  {/* Recommended Action */}
                  {c.recommended_action && (
                    <div className="p-2.5 bg-slate-950/70 border border-slate-800 rounded-lg text-xs flex items-center gap-2">
                      <span className="text-slate-500 font-mono">Recommended Action:</span>
                      <span className="font-semibold text-slate-300">{c.recommended_action}</span>
                    </div>
                  )}

                  {/* Notes / Edit Section */}
                  {editingCaseId === c.id ? (
                    <div className="p-3 bg-slate-950 border border-cyan-500/40 rounded-lg space-y-3 text-xs">
                      <div className="flex items-center gap-3">
                        <label className="text-slate-400 font-mono">Change Status:</label>
                        <select
                          value={statusInput}
                          onChange={(e) => setStatusInput(e.target.value)}
                          className="bg-slate-900 border border-slate-700 rounded p-1 text-slate-200"
                        >
                          <option value="open">Open</option>
                          <option value="in_investigation">In Investigation</option>
                          <option value="quarantined">Quarantined</option>
                          <option value="closed">Closed / Resolved</option>
                        </select>
                      </div>

                      <div>
                        <label className="block text-slate-400 font-mono mb-1">Analyst Notes:</label>
                        <textarea
                          value={notesInput}
                          onChange={(e) => setNotesInput(e.target.value)}
                          rows={2}
                          className="w-full bg-slate-900 border border-slate-700 rounded p-2 text-slate-200 focus:outline-none focus:border-cyan-500"
                        />
                      </div>

                      <div className="flex justify-end gap-2">
                        <button
                          onClick={() => setEditingCaseId(null)}
                          className="px-3 py-1 rounded bg-slate-800 text-slate-400 hover:text-white"
                        >
                          Cancel
                        </button>
                        <button
                          onClick={() => handleSaveCase(c.id)}
                          className="px-3 py-1 rounded bg-cyan-600 hover:bg-cyan-500 text-white font-bold"
                        >
                          Save Changes
                        </button>
                      </div>
                    </div>
                  ) : (
                    c.analyst_notes && (
                      <div className="text-xs text-slate-400 bg-slate-950/40 p-2.5 rounded border border-slate-800/80">
                        <span className="text-slate-500 font-mono block mb-1">Analyst Activity Log:</span>
                        <p className="whitespace-pre-wrap">{c.analyst_notes}</p>
                      </div>
                    )
                  )}

                  <div className="flex items-center justify-between text-[11px] font-mono text-slate-500 pt-1">
                    <span>Created: {new Date(c.created_at).toLocaleString()}</span>
                    <span>Assigned to: {c.assigned_to || 'SOC Tier 1 Queue'}</span>
                  </div>
                </div>
              ))
            ) : (
              <p className="text-xs text-slate-500 py-8 text-center bg-slate-900/60 rounded-xl border border-slate-800">
                No cases found in this queue.
              </p>
            )}
          </div>
        </div>
      ) : (
        /* Audit Trail View */
        <div className="bg-slate-900/80 border border-slate-800 rounded-xl shadow-sm overflow-hidden">
          <div className="p-4 border-b border-slate-800">
            <h3 className="text-sm font-bold text-slate-100 flex items-center gap-2">
              <History className="w-4 h-4 text-cyan-400" />
              <span>Immutable Action & Quarantine Audit Registry</span>
            </h3>
            <p className="text-xs text-slate-400 mt-0.5">
              Tracks every authorized mailbox modification, status change, and system event for regulatory compliance
            </p>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-950/70 border-b border-slate-800 text-slate-400 uppercase font-mono tracking-wider">
                <tr>
                  <th className="py-3 px-4">Timestamp</th>
                  <th className="py-3 px-4">Actor</th>
                  <th className="py-3 px-4">Action</th>
                  <th className="py-3 px-4">Target Type</th>
                  <th className="py-3 px-4">Target ID</th>
                  <th className="py-3 px-4">Audit Details</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80 font-mono">
                {auditLogs.length > 0 ? (
                  auditLogs.map((log) => (
                    <tr key={log.id} className="hover:bg-slate-800/40">
                      <td className="py-3 px-4 text-slate-400 whitespace-nowrap">
                        {new Date(log.created_at).toLocaleString()}
                      </td>
                      <td className="py-3 px-4 text-cyan-300 font-bold whitespace-nowrap">
                        {log.actor}
                      </td>
                      <td className="py-3 px-4 whitespace-nowrap">
                        <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                          log.action.includes('quarantine') ? 'bg-red-950 text-red-400 border border-red-800' :
                          log.action.includes('connect') ? 'bg-emerald-950 text-emerald-300 border border-emerald-800' :
                          'bg-slate-950 text-slate-300 border border-slate-800'
                        }`}>
                          {log.action}
                        </span>
                      </td>
                      <td className="py-3 px-4 text-slate-400 uppercase text-[11px]">
                        {log.target_type}
                      </td>
                      <td className="py-3 px-4 text-slate-300">
                        #{log.target_id}
                      </td>
                      <td className="py-3 px-4 text-slate-400 max-w-sm truncate text-[11px]">
                        {JSON.stringify(log.details)}
                      </td>
                    </tr>
                  ))
                ) : (
                  <tr>
                    <td colSpan={6} className="py-8 text-center text-slate-500">
                      No audit events recorded yet.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
