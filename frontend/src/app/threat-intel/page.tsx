'use client';

import React, { useEffect, useState } from 'react';
import Link from 'next/link';
import { 
  Database, 
  Search, 
  Filter, 
  ExternalLink, 
  RefreshCw, 
  Share2, 
  Globe, 
  Paperclip, 
  Link as LinkIcon 
} from 'lucide-react';
import { getIndicators, fetchApi } from '@/lib/api';

export default function ThreatIntelPage() {
  const [indicators, setIndicators] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [typeFilter, setTypeFilter] = useState('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedIOC, setSelectedIOC] = useState<any | null>(null);
  const [relatedEmails, setRelatedEmails] = useState<any[]>([]);
  const [loadingRelated, setLoadingRelated] = useState(false);

  const fetchIOCs = async () => {
    try {
      setLoading(true);
      const data = await getIndicators({
        indicator_type: typeFilter,
        search: searchQuery
      });
      setIndicators(data);
    } catch (err) {
      console.error('Failed to fetch indicators:', err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchIOCs();
  }, [typeFilter]);

  const handleSelectIOC = async (ioc: any) => {
    setSelectedIOC(ioc);
    try {
      setLoadingRelated(true);
      const res = await fetchApi<any[]>(`/indicators/${ioc.id}/related-emails`);
      setRelatedEmails(res);
    } catch (err) {
      console.error('Failed to fetch related emails for IOC:', err);
    } finally {
      setLoadingRelated(false);
    }
  };

  const getTypeIcon = (type: string) => {
    switch (type.toLowerCase()) {
      case 'url': return <LinkIcon className="w-3.5 h-3.5 text-cyan-400" />;
      case 'domain': return <Globe className="w-3.5 h-3.5 text-blue-400" />;
      case 'ip': return <Globe className="w-3.5 h-3.5 text-amber-400" />;
      case 'sha256': return <Paperclip className="w-3.5 h-3.5 text-rose-400" />;
      default: return <Database className="w-3.5 h-3.5 text-slate-400" />;
    }
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div>
        <h1 className="text-xl font-bold text-slate-100 flex items-center gap-2">
          <Database className="w-5 h-5 text-cyan-400" />
          <span>Threat Intelligence & Extracted IOCs</span>
        </h1>
        <p className="text-xs text-slate-400">
          Forensic indicators, malicious domains, redirect URLs, SHA-256 hashes, and campaign correlations
        </p>
      </div>

      {/* Filter and Search Bar */}
      <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-4 flex flex-col md:flex-row gap-3 items-stretch md:items-center justify-between shadow-sm">
        <div className="flex-1 relative">
          <Search className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            onKeyDown={(e) => e.key === 'Enter' && fetchIOCs()}
            placeholder="Search indicator value (domain, IP, URL, or hash)..."
            className="w-full bg-slate-950 border border-slate-800 rounded-lg pl-9 pr-4 py-2 text-xs text-slate-200 placeholder:text-slate-500 focus:outline-none focus:border-cyan-500"
          />
        </div>

        <div className="flex items-center gap-2 flex-wrap">
          <div className="flex items-center gap-1.5 text-xs text-slate-400 font-medium">
            <Filter className="w-3.5 h-3.5" />
            <span>Type:</span>
          </div>
          {['all', 'domain', 'url', 'ip', 'sha256'].map((t) => (
            <button
              key={t}
              onClick={() => setTypeFilter(t)}
              className={`px-2.5 py-1 rounded-lg text-xs font-medium uppercase font-mono transition-all ${
                typeFilter === t
                  ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/40 shadow-sm'
                  : 'bg-slate-950 text-slate-400 border border-slate-800 hover:text-slate-200'
              }`}
            >
              {t}
            </button>
          ))}
          <button
            onClick={fetchIOCs}
            className="p-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 ml-1"
          >
            <RefreshCw className="w-3.5 h-3.5" />
          </button>
        </div>
      </div>

      {/* Indicators Table & Detail Modal / Drawer */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Table: 2 or 3 cols */}
        <div className={`${selectedIOC ? 'lg:col-span-2' : 'lg:col-span-3'} bg-slate-900/80 border border-slate-800 rounded-xl shadow-sm overflow-hidden transition-all`}>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-950/70 border-b border-slate-800 text-slate-400 uppercase font-mono tracking-wider">
                <tr>
                  <th className="py-3 px-4">Type</th>
                  <th className="py-3 px-4">Indicator Value</th>
                  <th className="py-3 px-4">Severity</th>
                  <th className="py-3 px-4">Occurrences</th>
                  <th className="py-3 px-4">First Seen</th>
                  <th className="py-3 px-4 text-right">Inspect</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80">
                {loading ? (
                  <tr>
                    <td colSpan={6} className="py-8 text-center text-slate-500">
                      <RefreshCw className="w-5 h-5 animate-spin mx-auto text-cyan-400 mb-2" />
                      <span>Loading threat indicators...</span>
                    </td>
                  </tr>
                ) : indicators.length > 0 ? (
                  indicators.map((ioc) => (
                    <tr
                      key={ioc.id}
                      onClick={() => handleSelectIOC(ioc)}
                      className={`hover:bg-slate-800/40 cursor-pointer transition-colors ${
                        selectedIOC?.id === ioc.id ? 'bg-cyan-950/30' : ''
                      }`}
                    >
                      <td className="py-3 px-4 whitespace-nowrap">
                        <div className="flex items-center gap-1.5 font-mono uppercase text-[11px]">
                          {getTypeIcon(ioc.indicator_type)}
                          <span>{ioc.indicator_type}</span>
                        </div>
                      </td>
                      <td className="py-3 px-4 font-mono text-slate-200 max-w-sm truncate break-all">
                        {ioc.value}
                      </td>
                      <td className="py-3 px-4 whitespace-nowrap">
                        <span className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold uppercase ${
                          ioc.severity === 'critical' ? 'bg-red-950 text-red-400 border border-red-800' :
                          ioc.severity === 'high' ? 'bg-rose-950 text-rose-400 border border-rose-800' :
                          ioc.severity === 'medium' ? 'bg-amber-950 text-amber-400 border border-amber-800' :
                          'bg-slate-950 text-slate-400 border border-slate-800'
                        }`}>
                          {ioc.severity}
                        </span>
                      </td>
                      <td className="py-3 px-4 font-mono text-cyan-400 font-bold whitespace-nowrap">
                        {ioc.occurrence_count}x
                      </td>
                      <td className="py-3 px-4 font-mono text-slate-400 whitespace-nowrap">
                        {new Date(ioc.first_seen).toLocaleDateString()}
                      </td>
                      <td className="py-3 px-4 text-right whitespace-nowrap">
                        <button
                          onClick={(e) => {
                            e.stopPropagation();
                            handleSelectIOC(ioc);
                          }}
                          className="px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 text-cyan-300 text-xs font-semibold"
                        >
                          Correlate
                        </button>
                      </td>
                    </tr>
                  ))
                ) : (
                  <tr>
                    <td colSpan={6} className="py-8 text-center text-slate-500">
                      No indicators found matching the criteria.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>

        {/* Selected IOC Correlated Emails Sidebar */}
        {selectedIOC && (
          <div className="bg-slate-900/90 border border-cyan-500/30 rounded-xl p-5 shadow-xl space-y-4">
            <div className="flex items-start justify-between">
              <div>
                <span className="text-[10px] font-mono uppercase tracking-wider text-cyan-400 block">
                  Correlated IOC Profile
                </span>
                <h3 className="text-sm font-bold text-slate-100 font-mono break-all mt-0.5">
                  {selectedIOC.value}
                </h3>
              </div>
              <button
                onClick={() => setSelectedIOC(null)}
                className="text-slate-400 hover:text-white p-1"
              >
                ✕
              </button>
            </div>

            <div className="p-3 bg-slate-950/70 border border-slate-800 rounded-lg text-xs space-y-1.5 font-mono">
              <div><span className="text-slate-500">Context:</span> {selectedIOC.notes || 'Identified in inbound messages'}</div>
              <div><span className="text-slate-500">Total Sightings:</span> {selectedIOC.occurrence_count}</div>
              <div><span className="text-slate-500">Last Seen:</span> {new Date(selectedIOC.last_seen).toLocaleString()}</div>
            </div>

            {/* List of emails linking this IOC */}
            <div className="space-y-2">
              <span className="text-xs font-bold uppercase tracking-wider text-slate-300 block flex items-center gap-1.5">
                <Share2 className="w-3.5 h-3.5 text-cyan-400" />
                <span>Associated Mailbox Messages ({relatedEmails.length})</span>
              </span>

              {loadingRelated ? (
                <div className="text-center py-4 text-xs text-slate-500">
                  <RefreshCw className="w-4 h-4 animate-spin mx-auto text-cyan-400 mb-1" />
                  <span>Cross-referencing IOC links...</span>
                </div>
              ) : relatedEmails.length > 0 ? (
                <div className="space-y-2 max-h-80 overflow-y-auto">
                  {relatedEmails.map((em: any) => (
                    <Link
                      key={em.email_id}
                      href={`/investigation/${em.email_id}`}
                      className="block p-3 bg-slate-950 hover:bg-slate-800 border border-slate-800 rounded-lg transition-colors group"
                    >
                      <div className="flex items-center justify-between mb-1">
                        <span className="text-[10px] font-mono text-cyan-400">ID #{em.email_id}</span>
                        <span className="text-[10px] font-mono text-slate-500">{em.threat_level?.toUpperCase()}</span>
                      </div>
                      <div className="text-xs font-semibold text-slate-200 group-hover:text-cyan-300 truncate">
                        {em.subject || 'No Subject'}
                      </div>
                      <div className="text-[11px] text-slate-400 truncate mt-0.5">
                        {em.sender_email}
                      </div>
                    </Link>
                  ))}
                </div>
              ) : (
                <p className="text-xs text-slate-500">No emails currently associated with this indicator.</p>
              )}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
