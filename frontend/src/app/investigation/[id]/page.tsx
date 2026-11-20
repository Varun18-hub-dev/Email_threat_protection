'use client';

import React, { useEffect, useState } from 'react';
import Link from 'next/link';
import { useParams, useRouter } from 'next/navigation';
import { 
  ArrowLeft, 
  ShieldAlert, 
  CheckCircle, 
  AlertTriangle, 
  Globe, 
  Link as LinkIcon, 
  FileCode, 
  Paperclip, 
  Cpu, 
  AlertOctagon, 
  RefreshCw, 
  ExternalLink,
  ShieldCheck,
  MapPin,
  Lock,
  Share2
} from 'lucide-react';
import { getEmailDetail, quarantineEmail, markEmailSafe, getCorrelatedEmails } from '@/lib/api';
import { ThreatBadge } from '@/components/ThreatBadge';
import { QuarantineModal } from '@/components/QuarantineModal';

export default function EmailInvestigationDetailPage() {
  const params = useParams();
  const router = useRouter();
  const emailId = params.id as string;

  const [email, setEmail] = useState<any>(null);
  const [correlated, setCorrelated] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [activeTab, setActiveTab] = useState<'forensics' | 'bert' | 'body' | 'headers'>('forensics');
  const [isQuarantineOpen, setIsQuarantineOpen] = useState(false);
  const [actionSuccess, setActionSuccess] = useState<string | null>(null);

  const loadDetail = async () => {
    try {
      setLoading(true);
      const [emailData, corrData] = await Promise.all([
        getEmailDetail(emailId),
        getCorrelatedEmails(Number(emailId)).catch(() => ({ related_emails: [] }))
      ]);
      setEmail(emailData);
      setCorrelated(corrData?.related_emails || []);
    } catch (err) {
      console.error('Failed to load email detail:', err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (emailId) {
      loadDetail();
    }
  }, [emailId]);

  const handleQuarantine = async (reason: string) => {
    await quarantineEmail(Number(emailId), reason);
    setActionSuccess('Email successfully quarantined from recipient mailbox.');
    await loadDetail();
  };

  const handleMarkSafe = async () => {
    if (!confirm('Mark this email as false positive / safe?')) return;
    await markEmailSafe(Number(emailId), 'Analyst marked false positive after manual review');
    setActionSuccess('Threat cleared. Email marked as false positive.');
    await loadDetail();
  };

  if (loading && !email) {
    return (
      <div className="flex flex-col items-center justify-center min-h-[60vh] text-slate-400 gap-3">
        <RefreshCw className="w-8 h-8 animate-spin text-cyan-400" />
        <p className="font-mono text-sm">Dissecting headers, URLs, attachments and model inferences...</p>
      </div>
    );
  }

  if (!email) {
    return (
      <div className="text-center py-12 text-slate-400 space-y-3">
        <AlertTriangle className="w-8 h-8 text-rose-400 mx-auto" />
        <p>Email record #{emailId} was not found.</p>
        <Link href="/investigation" className="text-cyan-400 hover:underline text-xs">
          Return to email inventory
        </Link>
      </div>
    );
  }

  const geo = email.ip_geolocation_json || {};
  const bertProbs = email.bert_probabilities_json || {};
  const breakdown = email.score_breakdown_json || {};

  return (
    <div className="space-y-6">
      {/* Top Breadcrumb & Action Header */}
      <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4 border-b border-slate-800 pb-4">
        <div className="flex items-center gap-3">
          <Link
            href="/investigation"
            className="p-2 rounded-lg bg-slate-900 hover:bg-slate-800 text-slate-300 border border-slate-800 transition-colors"
          >
            <ArrowLeft className="w-4 h-4" />
          </Link>
          <div>
            <div className="flex items-center gap-2.5 flex-wrap">
              <span className="text-xs font-mono text-slate-500">Case ID #{email.id}</span>
              <ThreatBadge level={email.threat_level} score={email.threat_score} />
              {email.is_demo && (
                <span className="px-2 py-0.5 rounded text-[11px] font-mono font-bold bg-purple-950 text-purple-300 border border-purple-800">
                  DEMO FIXTURE
                </span>
              )}
              {email.is_quarantined && (
                <span className="px-2 py-0.5 rounded text-[11px] font-mono font-bold bg-red-950 text-red-400 border border-red-800">
                  QUARANTINED
                </span>
              )}
            </div>
            <h1 className="text-lg font-bold text-slate-100 mt-1">
              {email.subject || 'No Subject'}
            </h1>
          </div>
        </div>

        {/* Action Buttons */}
        <div className="flex items-center gap-2.5">
          {!email.is_quarantined && (
            <button
              onClick={() => setIsQuarantineOpen(true)}
              className="px-3.5 py-2 rounded-lg bg-red-600/20 hover:bg-red-600/30 border border-red-500/40 text-red-300 font-bold text-xs flex items-center gap-1.5 shadow-sm transition-all"
            >
              <AlertOctagon className="w-4 h-4 text-red-400" />
              <span>Quarantine Mailbox</span>
            </button>
          )}

          {email.threat_level !== 'safe' && (
            <button
              onClick={handleMarkSafe}
              className="px-3.5 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700 text-xs font-medium flex items-center gap-1.5 transition-all"
            >
              <ShieldCheck className="w-4 h-4 text-emerald-400" />
              <span>Mark False Positive</span>
            </button>
          )}
        </div>
      </div>

      {actionSuccess && (
        <div className="p-3 bg-emerald-950/60 border border-emerald-800 text-emerald-300 text-xs rounded-lg flex items-center justify-between">
          <span>{actionSuccess}</span>
          <button onClick={() => setActionSuccess(null)} className="text-slate-400 hover:text-white">✕</button>
        </div>
      )}

      {/* Recommended Action & Explainable Rationale Banner */}
      <div className={`p-4 rounded-xl border flex flex-col md:flex-row items-start md:items-center justify-between gap-4 shadow-lg ${
        email.threat_level in ['high', 'critical']
          ? 'bg-red-950/30 border-red-800/50 text-red-200'
          : email.threat_level === 'medium'
          ? 'bg-amber-950/30 border-amber-800/50 text-amber-200'
          : 'bg-slate-900 border-slate-800 text-slate-200'
      }`}>
        <div className="space-y-1">
          <div className="flex items-center gap-2">
            <span className="text-xs font-bold uppercase tracking-wider text-slate-400">Recommended SOC Action:</span>
            <span className="font-semibold text-sm">{email.recommended_action || 'Deliver normally'}</span>
          </div>
          <p className="text-xs text-slate-400 leading-relaxed max-w-3xl">
            {email.explanation_summary || 'Evidence evaluated against zero-trust baseline.'}
          </p>
        </div>

        <div className="shrink-0 flex items-center gap-3 bg-slate-950/70 border border-slate-800 p-3 rounded-lg font-mono text-center">
          <div>
            <div className="text-[10px] text-slate-500 uppercase">Composite Score</div>
            <div className="text-2xl font-black text-cyan-400">{(email.threat_score * 100).toFixed(0)}<span className="text-xs text-slate-500">/100</span></div>
          </div>
        </div>
      </div>

      {/* Tabs */}
      <div className="flex border-b border-slate-800 text-xs font-semibold">
        {[
          { key: 'forensics', label: 'Forensic Intelligence & Indicators' },
          { key: 'bert', label: 'BERT ML Model Telemetry' },
          { key: 'body', label: 'Sanitized Content Preview' },
          { key: 'headers', label: 'RFC822 Header Audit' }
        ].map((tab) => (
          <button
            key={tab.key}
            onClick={() => setActiveTab(tab.key as any)}
            className={`px-4 py-2.5 border-b-2 transition-all ${
              activeTab === tab.key
                ? 'border-cyan-400 text-cyan-400 bg-slate-900/60'
                : 'border-transparent text-slate-400 hover:text-slate-200'
            }`}
          >
            {tab.label}
          </button>
        ))}
      </div>

      {/* TAB 1: Forensics & Indicators */}
      {activeTab === 'forensics' && (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          {/* Col 1 & 2: URLs, Attachments, Auth */}
          <div className="lg:col-span-2 space-y-6">
            {/* Sender & Envelope Telemetry */}
            <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-5 shadow-sm space-y-3">
              <h3 className="text-xs font-bold uppercase tracking-wider text-slate-400">
                Sender & Transmission Metadata
              </h3>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
                <div>
                  <span className="text-slate-500 block">From:</span>
                  <span className="font-semibold text-slate-200">{email.sender_name || 'N/A'}</span>
                  <span className="text-slate-400 font-mono block">{email.sender_email}</span>
                </div>
                <div>
                  <span className="text-slate-500 block">Sender Domain:</span>
                  <span className="font-mono text-cyan-300">{email.sender_domain || 'N/A'}</span>
                </div>
                <div>
                  <span className="text-slate-500 block">Received Timestamp:</span>
                  <span className="font-mono text-slate-300">
                    {email.date_received ? new Date(email.date_received).toUTCString() : 'Unknown'}
                  </span>
                </div>
                <div>
                  <span className="text-slate-500 block">Provider Message ID:</span>
                  <span className="font-mono text-slate-400 truncate block max-w-xs">{email.provider_message_id}</span>
                </div>
              </div>

              {/* Authentication Results */}
              <div className="pt-3 border-t border-slate-800/80">
                <span className="text-xs font-bold uppercase tracking-wider text-slate-400 block mb-2">
                  Authentication Checks (SPF / DKIM / DMARC)
                </span>
                <div className="flex items-center gap-3 font-mono text-xs">
                  <div className={`px-2.5 py-1 rounded border flex items-center gap-1.5 ${
                    email.spf_result === 'pass' ? 'bg-emerald-950/60 border-emerald-800 text-emerald-300' : 'bg-red-950/60 border-red-800 text-red-300'
                  }`}>
                    <span>SPF:</span>
                    <span className="font-bold uppercase">{email.spf_result || 'none'}</span>
                  </div>
                  <div className={`px-2.5 py-1 rounded border flex items-center gap-1.5 ${
                    email.dkim_result === 'pass' ? 'bg-emerald-950/60 border-emerald-800 text-emerald-300' : 'bg-slate-950 border-slate-800 text-slate-400'
                  }`}>
                    <span>DKIM:</span>
                    <span className="font-bold uppercase">{email.dkim_result || 'none'}</span>
                  </div>
                  <div className={`px-2.5 py-1 rounded border flex items-center gap-1.5 ${
                    email.dmarc_result === 'pass' ? 'bg-emerald-950/60 border-emerald-800 text-emerald-300' : 'bg-red-950/60 border-red-800 text-red-300'
                  }`}>
                    <span>DMARC:</span>
                    <span className="font-bold uppercase">{email.dmarc_result || 'none'}</span>
                  </div>
                </div>
              </div>
            </div>

            {/* Extracted URLs Analysis */}
            <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-5 shadow-sm space-y-3">
              <div className="flex items-center justify-between">
                <h3 className="text-xs font-bold uppercase tracking-wider text-slate-400 flex items-center gap-2">
                  <LinkIcon className="w-4 h-4 text-cyan-400" />
                  <span>Embedded Hyperlink Forensics ({email.urls_json?.length || 0})</span>
                </h3>
              </div>

              {email.urls_json?.length > 0 ? (
                <div className="space-y-3">
                  {email.urls_json.map((u: any, idx: number) => (
                    <div key={idx} className="p-3 bg-slate-950/70 border border-slate-800 rounded-lg text-xs space-y-1.5">
                      <div className="flex items-center justify-between gap-2 flex-wrap">
                        <span className="font-mono text-cyan-300 font-medium break-all">{u.defanged}</span>
                        {u.impersonated_brand && (
                          <span className="px-2 py-0.5 rounded text-[10px] bg-red-950 text-red-400 border border-red-800 font-mono font-bold">
                            Spoofing: {u.impersonated_brand}
                          </span>
                        )}
                      </div>
                      <div className="flex items-center gap-4 text-slate-400 font-mono text-[11px]">
                        <span>Domain: {u.domain}</span>
                        <span>TLD: .{u.tld}</span>
                        <span>Entropy: {u.domain_entropy}</span>
                        <span>Risk Score: {u.risk_score}</span>
                      </div>
                      {u.risk_indicators?.length > 0 && (
                        <div className="pt-1 text-rose-300 text-[11px] space-y-0.5">
                          {u.risk_indicators.map((ind: string, i: number) => (
                            <div key={i}>• {ind}</div>
                          ))}
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              ) : (
                <p className="text-xs text-slate-500">No embedded URLs detected in message body.</p>
              )}
            </div>

            {/* Attachment Forensics */}
            <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-5 shadow-sm space-y-3">
              <h3 className="text-xs font-bold uppercase tracking-wider text-slate-400 flex items-center gap-2">
                <Paperclip className="w-4 h-4 text-cyan-400" />
                <span>Attachment Forensic Signatures ({email.attachments_json?.length || 0})</span>
              </h3>

              {email.attachments_json?.length > 0 ? (
                <div className="space-y-3">
                  {email.attachments_json.map((att: any, idx: number) => (
                    <div key={idx} className="p-3 bg-slate-950/70 border border-slate-800 rounded-lg text-xs space-y-1.5">
                      <div className="flex items-center justify-between">
                        <span className="font-bold text-slate-200">{att.name}</span>
                        {att.is_suspicious && (
                          <span className="px-2 py-0.5 rounded text-[10px] bg-red-950 text-red-400 border border-red-800 font-mono font-bold">
                            HIGH RISK PAYLOAD
                          </span>
                        )}
                      </div>
                      <div className="text-slate-400 font-mono text-[11px] space-y-1">
                        <div>MIME Type: {att.mime_type} • Size: {(att.size_bytes / 1024).toFixed(1)} KB</div>
                        <div className="break-all"><span className="text-slate-500">SHA-256:</span> {att.sha256}</div>
                      </div>
                      {att.risk_indicators?.length > 0 && (
                        <div className="text-rose-300 text-[11px] pt-1">
                          {att.risk_indicators.map((ind: string, i: number) => (
                            <div key={i}>• {ind}</div>
                          ))}
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              ) : (
                <p className="text-xs text-slate-500">No file attachments detected in message.</p>
              )}
            </div>
          </div>

          {/* Col 3: Originating IP Geolocation & Threat Correlation */}
          <div className="space-y-6">
            {/* Originating IP Geolocation Card */}
            <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-5 shadow-sm space-y-3">
              <h3 className="text-xs font-bold uppercase tracking-wider text-slate-400 flex items-center gap-2">
                <Globe className="w-4 h-4 text-cyan-400" />
                <span>Originating Network Geolocation</span>
              </h3>

              <div className="bg-slate-950/70 border border-slate-800 rounded-lg p-3 text-xs space-y-2">
                <div className="flex items-center justify-between">
                  <span className="text-slate-500 font-mono">Originating IP:</span>
                  <span className="font-mono text-cyan-300 font-bold">{email.originating_ip || 'Internal Network'}</span>
                </div>
                <div className="flex items-center justify-between">
                  <span className="text-slate-500 font-mono">Country:</span>
                  <span className="text-slate-200 font-semibold">{geo.country || 'Unknown'}</span>
                </div>
                <div className="flex items-center justify-between">
                  <span className="text-slate-500 font-mono">City / Region:</span>
                  <span className="text-slate-300">{geo.city || 'Unknown'}</span>
                </div>
                <div className="flex items-center justify-between">
                  <span className="text-slate-500 font-mono">ISP / Org:</span>
                  <span className="text-slate-300 truncate max-w-[160px]">{geo.org || geo.isp || 'N/A'}</span>
                </div>
                <div className="flex items-center justify-between">
                  <span className="text-slate-500 font-mono">ASN:</span>
                  <span className="text-slate-400 font-mono">{geo.asn || 'N/A'}</span>
                </div>
              </div>

              {/* Mandatory Caveat Disclaimer */}
              <div className="p-2.5 bg-blue-950/30 border border-blue-900/50 rounded-lg text-[10px] text-blue-200/80 leading-relaxed font-mono">
                ⚠️ <span className="font-bold">Approximate Geolocation Caveat:</span> {geo.disclaimer || 'Adversaries often route via VPNs/Tor. This does not prove the physical identity of the sender.'}
              </div>
            </div>

            {/* Correlated Incidents */}
            <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-5 shadow-sm space-y-3">
              <h3 className="text-xs font-bold uppercase tracking-wider text-slate-400 flex items-center gap-2">
                <Share2 className="w-4 h-4 text-cyan-400" />
                <span>Correlated Threat Campaigns ({correlated.length})</span>
              </h3>

              {correlated.length > 0 ? (
                <div className="space-y-2.5">
                  {correlated.map((rel: any) => (
                    <Link
                      key={rel.email_id}
                      href={`/investigation/${rel.email_id}`}
                      className="block p-2.5 bg-slate-950/70 hover:bg-slate-800/60 border border-slate-800 rounded-lg transition-colors group"
                    >
                      <div className="flex items-center justify-between mb-1">
                        <ThreatBadge level={rel.threat_level} score={rel.threat_score} />
                        <span className="text-[10px] font-mono text-slate-500">ID #{rel.email_id}</span>
                      </div>
                      <div className="text-xs font-semibold text-slate-200 group-hover:text-cyan-300 truncate">
                        {rel.subject || 'No Subject'}
                      </div>
                      <div className="text-[11px] text-slate-400 truncate mt-0.5">
                        Shared IOCs: {rel.shared_indicators?.map((s: any) => s.value).join(', ')}
                      </div>
                    </Link>
                  ))}
                </div>
              ) : (
                <p className="text-xs text-slate-500">
                  No other emails currently share these extracted IOCs.
                </p>
              )}
            </div>
          </div>
        </div>
      )}

      {/* TAB 2: BERT ML Telemetry */}
      {activeTab === 'bert' && (
        <div className="space-y-6">
          <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-5 shadow-sm space-y-4">
            <h3 className="text-xs font-bold uppercase tracking-wider text-slate-400 flex items-center gap-2">
              <Cpu className="w-4 h-4 text-cyan-400" />
              <span>BERT Classifier Inferences & Probabilities</span>
            </h3>

            <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs font-mono">
              <div className="p-3 bg-slate-950/70 border border-slate-800 rounded-lg">
                <span className="text-slate-500 block">Predicted Classification:</span>
                <span className="text-base font-bold text-cyan-300 uppercase mt-1 block">
                  {email.bert_predicted_label || 'Unknown'}
                </span>
              </div>
              <div className="p-3 bg-slate-950/70 border border-slate-800 rounded-lg">
                <span className="text-slate-500 block">Model Confidence:</span>
                <span className="text-base font-bold text-slate-200 mt-1 block">
                  {((email.bert_confidence || 0) * 100).toFixed(1)}%
                </span>
              </div>
              <div className="p-3 bg-slate-950/70 border border-slate-800 rounded-lg">
                <span className="text-slate-500 block">Model Version:</span>
                <span className="text-xs font-medium text-slate-300 mt-1 block truncate">
                  {email.bert_model_version || 'bert-threat-v1.0'}
                </span>
              </div>
            </div>

            {/* Class Probability Breakdown */}
            <div className="space-y-3 pt-2">
              <span className="text-xs font-bold uppercase tracking-wider text-slate-400 block">
                Softmax Class Probabilities
              </span>
              {['phishing', 'bec', 'legitimate'].map((cls) => {
                const prob = bertProbs[cls] || 0;
                return (
                  <div key={cls} className="space-y-1 text-xs">
                    <div className="flex justify-between font-mono">
                      <span className="capitalize text-slate-300">{cls}</span>
                      <span className="text-cyan-400 font-bold">{(prob * 100).toFixed(1)}%</span>
                    </div>
                    <div className="w-full h-2 rounded-full bg-slate-800 overflow-hidden">
                      <div
                        style={{ width: `${prob * 100}%` }}
                        className={`h-full ${
                          cls === 'phishing' ? 'bg-red-500' : cls === 'bec' ? 'bg-amber-500' : 'bg-emerald-500'
                        }`}
                      />
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        </div>
      )}

      {/* TAB 3: Sanitized Body Preview */}
      {activeTab === 'body' && (
        <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-5 shadow-sm space-y-4">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span className="font-bold uppercase tracking-wider">Sanitized Message Body</span>
            <span className="font-mono text-emerald-400">Neutralized Active Scripts</span>
          </div>

          <div className="p-4 bg-slate-950 border border-slate-800/80 rounded-lg font-sans text-xs text-slate-200 leading-relaxed whitespace-pre-wrap max-h-[600px] overflow-y-auto">
            {email.body_plain || 'No plain text representation available in message.'}
          </div>
        </div>
      )}

      {/* TAB 4: RFC822 Header Audit */}
      {activeTab === 'headers' && (
        <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-5 shadow-sm space-y-4">
          <span className="text-xs font-bold uppercase tracking-wider text-slate-400 block">
            Normalized RFC822 Email Headers
          </span>
          <div className="p-4 bg-slate-950 border border-slate-800 rounded-lg font-mono text-[11px] text-slate-300 max-h-[600px] overflow-y-auto space-y-1">
            {Object.entries(email.headers_json || {}).map(([key, val]: any) => (
              <div key={key} className="break-all">
                <span className="text-cyan-400 font-bold">{key}:</span> {String(val)}
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Quarantine Modal */}
      <QuarantineModal
        isOpen={isQuarantineOpen}
        onClose={() => setIsQuarantineOpen(false)}
        emailId={email.id}
        subject={email.subject || 'No Subject'}
        sender={email.sender_email}
        onConfirm={handleQuarantine}
      />
    </div>
  );
}
