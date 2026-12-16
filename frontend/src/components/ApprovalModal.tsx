
import React, { useState } from 'react';
import { X, CheckCircle, XCircle, Loader2 } from 'lucide-react';
import { Incident } from '../types';

interface ApprovalModalProps {
  incident: Incident;
  mode: 'approve' | 'reject';
  onClose: () => void;
  onConfirm: (incidentId: string, comments: string) => Promise<void>;
}

export const ApprovalModal: React.FC<ApprovalModalProps> = ({
  incident,
  mode,
  onClose,
  onConfirm,
}) => {
  const [comments, setComments] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();

    if (submitting) return;

    setSubmitting(true);

    try {
      await onConfirm(incident.id, comments);
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 backdrop-blur-sm p-4">
      <div className="bg-[#111827] border border-[#1F2937] rounded-xl max-w-md w-full p-6 shadow-2xl">
        <div className="flex items-center justify-between pb-4 border-b border-gray-800">
          <h3 className="text-lg font-bold text-white flex items-center gap-2">
            {mode === 'approve' ? (
              <>
                <CheckCircle className="w-5 h-5 text-emerald-400" />
                Confirm Incident Approval
              </>
            ) : (
              <>
                <XCircle className="w-5 h-5 text-red-400" />
                Reject Proposed Action
              </>
            )}
          </h3>

          <button
            type="button"
            onClick={onClose}
            disabled={submitting}
            className="text-gray-400 hover:text-white transition-colors disabled:opacity-40"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="mt-4 space-y-4">
          <div className="p-4 rounded-lg bg-gray-900/60 border border-gray-800 text-xs font-mono space-y-1.5 text-gray-300">
            <p>
              <span className="text-gray-500">Incident ID:</span> #{incident.id}
            </p>
            <p>
              <span className="text-gray-500">Recommended Action:</span>{' '}
              {incident.recommended_action}
            </p>
            <p>
              <span className="text-gray-500">Risk Score:</span>{' '}
              {incident.risk_score}
            </p>
            <p>
              <span className="text-gray-500">Current Decision:</span>{' '}
              {incident.decision}
            </p>
          </div>

          {mode === 'approve' && (
            <p className="text-xs text-blue-300 bg-blue-500/10 border border-blue-500/20 rounded-lg p-3">
              Approval records a simulated decision only. No firewall or device action is executed.
            </p>
          )}

          <div>
            <label className="block text-xs font-medium text-gray-400 uppercase tracking-wider mb-2">
              Analyst Decision Notes
            </label>

            <textarea
              rows={3}
              value={comments}
              onChange={(e) => setComments(e.target.value)}
              disabled={submitting}
              placeholder="Enter justification or SOC notes..."
              className="w-full bg-gray-900 border border-gray-800 rounded-lg p-3 text-sm text-gray-200 focus:outline-none focus:border-blue-500 font-mono disabled:opacity-50"
            />
            <p className="text-xs text-gray-500 mt-1">
              Notes are not saved to the database yet.
            </p>
          </div>

          <div className="flex justify-end space-x-3 pt-2">
            <button
              type="button"
              onClick={onClose}
              disabled={submitting}
              className="px-4 py-2 bg-gray-800 hover:bg-gray-700 text-gray-300 rounded-lg text-sm font-medium transition-colors disabled:opacity-50"
            >
              Cancel
            </button>

            <button
              type="submit"
              disabled={submitting || incident.decision !== 'PENDING_APPROVAL'}
              className={`flex items-center gap-2 px-4 py-2 text-white rounded-lg text-sm font-medium transition-colors disabled:opacity-50 disabled:cursor-not-allowed ${mode === 'approve'
                  ? 'bg-emerald-600 hover:bg-emerald-500'
                  : 'bg-red-600 hover:bg-red-500'
                }`}
            >
              {submitting && <Loader2 className="w-4 h-4 animate-spin" />}
              {submitting
                ? 'Processing...'
                : `Confirm ${mode === 'approve' ? 'Approval' : 'Rejection'}`}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
};
