'use client';

import React, { useEffect, useState } from 'react';
import Link from 'next/link';
import { 
  ShieldAlert, 
  Mail, 
  AlertTriangle, 
  Server, 
  RefreshCw, 
  ArrowUpRight, 
  Clock, 
  CheckCircle2, 
  AlertOctagon,
  FileText
} from 'lucide-react';
import { getDashboardMetrics, getDailySummary, triggerAccountSync } from '@/lib/api';
import { ThreatBadge } from '@/components/ThreatBadge';

export default function OverviewPage() {
  const [metrics, setMetrics] = useState<any>(null);
  const [summary, setSummary] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [syncingId, setSyncingId] = useState<number | null>(null);

  const loadData = async () => {
    try {
      setLoading(true);
      const [metricsData, summaryData] = await Promise.all([
        getDashboardMetrics(),
        getDailySummary(24)
      ]);
      setMetrics(metricsData);
      setSummary(summaryData);
    } catch (err) {
      console.error('Failed to load dashboard data:', err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadData();
  }, []);

  const handleSync = async (accountId: number) => {
    try {
      setSyncingId(accountId);
      await triggerAccountSync(accountId);
      await loadData();
    } catch (err) {
      console.error('Sync failed:', err);
    } finally {
      setSyncingId(null);
    }
  };

  if (loading && !metrics) {
    return (
      <div className="flex flex-col items-center justify-center min-h-[60vh] text-slate-400 gap-3">
        <RefreshCw className="w-8 h-8 animate-spin text-cyan-400" />
        <p className="font-mono text-sm">Loading security intelligence dashboard...</p>
      </div>
    );
  }

  const dist = metrics?.threat_distribution || { critical: 0, high: 0, medium: 0, low: 0, safe: 0 };
  const total = metrics?.total_emails_scanned || 0;

  return (
    <div className="space-y-6">
      {/* Top Banner / Briefing */}
      {summary?.executive_briefing && (
        <div className="bg-gradient-to-r from-blue-950/40 via-slate-900 to-slate-900 border border-blue-800/40 rounded-xl p-4 flex items-start gap-3.5 shadow-lg">
          <div className="p-2 rounded-lg bg-blue-500/20 text-cyan-400 shrink-0 mt-0.5">
            <ShieldAlert className="w-5 h-5" />
          </div>
          <div className="flex-1 text-sm">
            <div className="flex items-center gap-2 mb-1">
              <span className="font-bold text-slate-200">Daily Threat Intelligence Briefing</span>
              <span className="text-[11px] font-mono px-2 py-0.5 rounded bg-blue-950 text-blue-300 border border-blue-800/60">
                Last 24 Hours
              </span>
            </div>
            <p className="text-slate-300 text-xs sm:text-sm leading-relaxed">
              {summary.executive_briefing}
            </p>
          </div>
        </div>
      )}

      {/* KPI Metric Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        {/* Total Scanned */}
        <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-5 shadow-sm">
          <div className="flex items-center justify-between text-slate-400 mb-2">
            <span className="text-xs font-semibold uppercase tracking-wider">Total Emails Scanned</span>
            <Mail className="w-4 h-4 text-cyan-400" />
          </div>
          <div className="text-3xl font-extrabold text-slate-100 font-mono">
            {metrics?.total_emails_scanned || 0}
          </div>
          <div className="mt-2 text-xs text-slate-400 flex items-center gap-1.5">
            <Clock className="w-3.5 h-3.5 text-slate-500" />
            <span>Last sync: {metrics?.last_sync_time ? new Date(metrics.last_sync_time).toLocaleTimeString() : 'Never'}</span>
          </div>
        </div>

        {/* Threats Detected */}
        <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-5 shadow-sm">
          <div className="flex items-center justify-between text-slate-400 mb-2">
            <span className="text-xs font-semibold uppercase tracking-wider">Threats Flagged</span>
            <AlertTriangle className="w-4 h-4 text-rose-400" />
          </div>
          <div className="text-3xl font-extrabold text-rose-400 font-mono">
            {metrics?.threats_detected || 0}
          </div>
          <div className="mt-2 text-xs text-slate-400 flex items-center gap-2">
            <span className="text-red-400 font-semibold">{dist.critical} critical</span>
            <span>•</span>
            <span className="text-rose-400 font-semibold">{dist.high} high</span>
            <span>•</span>
            <span className="text-amber-400 font-semibold">{dist.medium} med</span>
          </div>
        </div>

        {/* High Risk Cases */}
        <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-5 shadow-sm">
          <div className="flex items-center justify-between text-slate-400 mb-2">
            <span className="text-xs font-semibold uppercase tracking-wider">Active Incident Cases</span>
            <AlertOctagon className="w-4 h-4 text-amber-400" />
          </div>
          <div className="text-3xl font-extrabold text-amber-300 font-mono">
            {metrics?.high_risk_cases || 0}
          </div>
          <div className="mt-2 text-xs text-slate-400">
            <Link href="/cases" className="text-cyan-400 hover:underline flex items-center gap-1">
              <span>Review incident queue</span>
              <ArrowUpRight className="w-3 h-3" />
            </Link>
          </div>
        </div>

        {/* Connected Mailboxes */}
        <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-5 shadow-sm">
          <div className="flex items-center justify-between text-slate-400 mb-2">
            <span className="text-xs font-semibold uppercase tracking-wider">Monitored Mailboxes</span>
            <Server className="w-4 h-4 text-emerald-400" />
          </div>
          <div className="text-3xl font-extrabold text-slate-100 font-mono">
            {metrics?.active_mailboxes || 0}
          </div>
          <div className="mt-2 text-xs text-slate-400">
            <Link href="/settings" className="text-cyan-400 hover:underline flex items-center gap-1">
              <span>Manage OAuth connectors</span>
              <ArrowUpRight className="w-3 h-3" />
            </Link>
          </div>
        </div>
      </div>

      {/* Threat Distribution Bar */}
      <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-5 shadow-sm">
        <h3 className="text-xs font-bold uppercase tracking-wider text-slate-300 mb-3">
          Threat Classification Distribution
        </h3>
        {total > 0 ? (
          <div className="space-y-2">
            <div className="w-full h-3 rounded-full bg-slate-800 flex overflow-hidden">
              <div style={{ width: `${(dist.critical / total) * 100}%` }} className="bg-red-600 transition-all" title="Critical" />
              <div style={{ width: `${(dist.high / total) * 100}%` }} className="bg-rose-500 transition-all" title="High" />
              <div style={{ width: `${(dist.medium / total) * 100}%` }} className="bg-amber-500 transition-all" title="Medium" />
              <div style={{ width: `${(dist.low / total) * 100}%` }} className="bg-blue-500 transition-all" title="Low" />
              <div style={{ width: `${(dist.safe / total) * 100}%` }} className="bg-emerald-500 transition-all" title="Safe" />
            </div>
            <div className="flex flex-wrap items-center justify-between text-xs text-slate-400 font-mono pt-1">
              <span className="flex items-center gap-1.5"><span className="w-2.5 h-2.5 rounded bg-red-600" /> Critical: {dist.critical}</span>
              <span className="flex items-center gap-1.5"><span className="w-2.5 h-2.5 rounded bg-rose-500" /> High: {dist.high}</span>
              <span className="flex items-center gap-1.5"><span className="w-2.5 h-2.5 rounded bg-amber-500" /> Medium: {dist.medium}</span>
              <span className="flex items-center gap-1.5"><span className="w-2.5 h-2.5 rounded bg-blue-500" /> Low: {dist.low}</span>
              <span className="flex items-center gap-1.5"><span className="w-2.5 h-2.5 rounded bg-emerald-500" /> Safe: {dist.safe}</span>
            </div>
          </div>
        ) : (
          <p className="text-xs text-slate-500">No email records ingested yet.</p>
        )}
      </div>

      {/* Main Grid: Recent Alerts & Monitored Mailboxes */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Left 2 Cols: Recent Flagged Alerts */}
        <div className="lg:col-span-2 bg-slate-900/80 border border-slate-800 rounded-xl p-5 shadow-sm space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <h3 className="text-sm font-bold text-slate-100">Recent High-Risk Security Alerts</h3>
              <p className="text-xs text-slate-400">Suspicious messages flagged by BERT & Forensic Scorer</p>
            </div>
            <Link
              href="/investigation"
              className="text-xs font-semibold text-cyan-400 hover:text-cyan-300 flex items-center gap-1"
            >
              <span>View all emails</span>
              <ArrowUpRight className="w-3.5 h-3.5" />
            </Link>
          </div>

          <div className="divide-y divide-slate-800/80">
            {metrics?.recent_alerts?.length > 0 ? (
              metrics.recent_alerts.map((alert: any) => (
                <Link
                  key={alert.id}
                  href={`/investigation/${alert.id}`}
                  className="block py-3 hover:bg-slate-800/40 rounded-lg px-2 -mx-2 transition-colors group"
                >
                  <div className="flex items-start justify-between gap-3">
                    <div className="space-y-1 min-w-0 flex-1">
                      <div className="flex items-center gap-2 flex-wrap">
                        <ThreatBadge level={alert.threat_level} score={alert.threat_score} />
                        <span className="text-xs font-mono text-cyan-400/90 font-medium">
                          {alert.threat_category || 'Suspected Threat'}
                        </span>
                        {alert.is_demo && (
                          <span className="px-1.5 py-0.5 rounded text-[10px] bg-purple-950 text-purple-300 border border-purple-800 font-mono font-bold">
                            DEMO
                          </span>
                        )}
                        {alert.is_quarantined && (
                          <span className="px-1.5 py-0.5 rounded text-[10px] bg-red-950 text-red-400 border border-red-800 font-mono font-bold">
                            QUARANTINED
                          </span>
                        )}
                      </div>
                      <h4 className="text-sm font-semibold text-slate-100 group-hover:text-cyan-300 transition-colors truncate">
                        {alert.subject || 'No Subject'}
                      </h4>
                      <p className="text-xs text-slate-400 truncate">
                        From: <span className="text-slate-300">{alert.sender_name || alert.sender_email}</span> • {alert.sender_email}
                      </p>
                    </div>
                    <div className="text-right shrink-0 text-xs font-mono text-slate-500">
                      {alert.date_received ? new Date(alert.date_received).toLocaleDateString() : 'Recent'}
                    </div>
                  </div>
                </Link>
              ))
            ) : (
              <p className="text-xs text-slate-500 py-6 text-center">
                No high-risk alerts detected. Mailboxes are currently clean.
              </p>
            )}
          </div>
        </div>

        {/* Right 1 Col: Connected Mailbox Health & Sync Controls */}
        <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-5 shadow-sm space-y-4">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-bold text-slate-100">Mailbox Health</h3>
            <Link href="/settings" className="text-xs font-semibold text-cyan-400 hover:text-cyan-300">
              Configure
            </Link>
          </div>

          <div className="space-y-3">
            {metrics?.monitoring_health?.map((acc: any) => (
              <div
                key={acc.id}
                className="p-3 bg-slate-950/60 border border-slate-800/80 rounded-lg space-y-2 text-xs"
              >
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-1.5 min-w-0">
                    <span className="font-semibold text-slate-200 truncate max-w-[150px]">
                      {acc.account}
                    </span>
                    {acc.is_demo ? (
                      <span className="text-[9px] bg-purple-950/80 text-purple-300 border border-purple-800/60 px-1 py-0.2 rounded font-mono">DEMO</span>
                    ) : (
                      <span className="text-[9px] bg-blue-950/80 text-blue-300 border border-blue-800/60 px-1 py-0.2 rounded font-mono">LIVE</span>
                    )}
                  </div>
                  <span className="uppercase text-[10px] font-mono px-1.5 py-0.5 rounded bg-slate-800 text-slate-300">
                    {acc.provider}
                  </span>
                </div>

                <div className="flex items-center justify-between text-slate-400">
                  <div className="flex items-center gap-1.5">
                    <span className={`w-2 h-2 rounded-full ${acc.status === 'syncing' ? 'bg-amber-400 animate-ping' : acc.error ? 'bg-red-400' : 'bg-emerald-400'}`} />
                    <span className="capitalize">{acc.status}</span>
                  </div>
                  <button
                    onClick={() => handleSync(acc.id)}
                    disabled={syncingId === acc.id || acc.status === 'syncing'}
                    className="p-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 disabled:opacity-50"
                    title="Trigger incremental sync now"
                  >
                    <RefreshCw className={`w-3.5 h-3.5 ${syncingId === acc.id ? 'animate-spin text-cyan-400' : ''}`} />
                  </button>
                </div>

                <div className="text-[11px] font-mono space-y-0.5 pt-1 border-t border-slate-900">
                  <div className="text-slate-400">Last sync: {acc.last_synced ? new Date(acc.last_synced).toLocaleTimeString() : 'Pending'}</div>
                  <div className="text-cyan-400/90">Next scan: {acc.next_scheduled_scan ? new Date(acc.next_scheduled_scan).toLocaleTimeString() : 'N/A'}</div>
                </div>
              </div>
            ))}
          </div>

          <div className="pt-2 border-t border-slate-800">
            <Link
              href="/settings"
              className="w-full py-2 px-3 rounded-lg bg-blue-600/20 hover:bg-blue-600/30 border border-blue-500/40 text-cyan-300 text-xs font-semibold flex items-center justify-center gap-2 transition-all"
            >
              <span>Connect New Mailbox</span>
              <ArrowUpRight className="w-3.5 h-3.5" />
            </Link>
          </div>
        </div>
      </div>
    </div>
  );
}
