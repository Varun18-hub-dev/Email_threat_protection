'use client';

import React, { useState } from 'react';
import { AlertOctagon, X, ShieldAlert, Check } from 'lucide-react';

interface QuarantineModalProps {
  isOpen: boolean;
  onClose: () => void;
  emailId: number;
  subject: string;
  sender: string;
  onConfirm: (reason: string) => Promise<void>;
}

export const QuarantineModal: React.FC<QuarantineModalProps> = ({
  isOpen,
  onClose,
  emailId,
  subject,
  sender,
  onConfirm
}) => {
  const [authorized, setAuthorized] = useState(false);
  const [reason, setReason] = useState('Confirmed phishing lure / credential harvesting payload');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  if (!isOpen) return null;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!authorized) {
      setError('You must explicitly authorize this quarantine action.');
      return;
    }
    if (!reason.trim()) {
      setError('Please provide an operational audit reason.');
      return;
    }

    try {
      setLoading(true);
      setError(null);
      await onConfirm(reason);
      onClose();
    } catch (err: any) {
      setError(err.message || 'Quarantine failed');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 backdrop-blur-sm p-4">
      <div className="bg-slate-900 border border-red-500/30 rounded-xl max-w-lg w-full p-6 shadow-2xl relative text-slate-100">
        <button
          onClick={onClose}
          className="absolute top-4 right-4 text-slate-400 hover:text-slate-100 p-1"
        >
          <X className="w-5 h-5" />
        </button>

        <div className="flex items-center gap-3 text-red-400 mb-4">
          <div className="p-2.5 bg-red-950/70 border border-red-800 rounded-lg">
            <AlertOctagon className="w-6 h-6" />
          </div>
          <div>
            <h3 className="text-lg font-bold">Authorized Mailbox Quarantine</h3>
            <p className="text-xs text-slate-400">Strictly Controlled Response Action (SIH26106)</p>
          </div>
        </div>

        <div className="bg-slate-950/70 border border-slate-800 rounded-lg p-3.5 mb-4 text-xs space-y-1.5">
          <div><span className="text-slate-500 font-mono">Target Email ID:</span> #{emailId}</div>
          <div><span className="text-slate-500 font-mono">Sender:</span> <span className="font-semibold">{sender}</span></div>
          <div className="truncate"><span className="text-slate-500 font-mono">Subject:</span> {subject}</div>
        </div>

        <form onSubmit={handleSubmit} className="space-y-4">
          <div>
            <label className="block text-xs font-semibold uppercase tracking-wider text-slate-300 mb-1.5">
              Operational Rationale / Incident Notes
            </label>
            <textarea
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              rows={3}
              className="w-full bg-slate-950 border border-slate-700 rounded-lg p-2.5 text-sm text-slate-100 focus:outline-none focus:border-red-500"
              placeholder="State the observed indicators and justification for isolating this message..."
              required
            />
          </div>

          <div className="flex items-start gap-3 bg-red-950/30 border border-red-900/40 rounded-lg p-3">
            <input
              type="checkbox"
              id="auth-check"
              checked={authorized}
              onChange={(e) => setAuthorized(e.target.checked)}
              className="mt-1 w-4 h-4 rounded border-slate-700 text-red-600 focus:ring-red-500 bg-slate-900"
            />
            <label htmlFor="auth-check" className="text-xs text-red-200/90 leading-relaxed cursor-pointer">
              I certify that I am authorized to isolate this email from the recipient mailbox. 
              This action will be logged in the immutable SOC audit registry.
            </label>
          </div>

          {error && (
            <p className="text-xs text-red-400 bg-red-950/60 p-2 rounded border border-red-800">
              {error}
            </p>
          )}

          <div className="flex justify-end gap-3 pt-2">
            <button
              type="button"
              onClick={onClose}
              disabled={loading}
              className="px-4 py-2 rounded-lg text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-300"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={loading || !authorized}
              className="px-4 py-2 rounded-lg text-xs font-bold bg-red-600 hover:bg-red-500 disabled:opacity-40 disabled:hover:bg-red-600 text-white flex items-center gap-2 shadow-lg shadow-red-950"
            >
              {loading ? 'Quarantining...' : 'Confirm Quarantine'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
};
