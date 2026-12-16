
import React, { useEffect, useState } from 'react';
import api from '../api/client';
import { Incident } from '../types';
import { IncidentTable } from '../components/IncidentTable';
import { ApprovalModal } from '../components/ApprovalModal';

export const Approvals: React.FC = () => {
  const [pendingIncidents, setPendingIncidents] = useState<Incident[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [actionLoading, setActionLoading] = useState(false);
  const [selectedIncident, setSelectedIncident] = useState<Incident | null>(null);
  const [modalMode, setModalMode] = useState<'approve' | 'reject'>('approve');

  const fetchPending = async () => {
    setLoading(true);
    setError('');

    try {
      const response = await api.get('/incidents/pending');
      setPendingIncidents(response.data);
    } catch (err) {
      console.error('Failed to fetch pending incidents', err);
      setError('Unable to load pending approvals. Please try again.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchPending();
  }, []);

  const handleApprove = (id: string) => {
    const incident = pendingIncidents.find((item) => item.id === id);

    if (incident?.decision === 'PENDING_APPROVAL') {
      setSelectedIncident(incident);
      setModalMode('approve');
    }
  };

  const handleReject = (id: string) => {
    const incident = pendingIncidents.find((item) => item.id === id);

    if (incident?.decision === 'PENDING_APPROVAL') {
      setSelectedIncident(incident);
      setModalMode('reject');
    }
  };

  const handleConfirm = async (
    incidentId: string,
    _comments: string
  ): Promise<void> => {
    if (actionLoading) return;

    setActionLoading(true);
    setError('');

    try {
      const endpoint =
        modalMode === 'approve'
          ? `/incidents/${incidentId}/approve`
          : `/incidents/${incidentId}/reject`;

      // Backend identifies the analyst from the JWT.
      await api.post(endpoint);

      setSelectedIncident(null);
      await fetchPending();
    } catch (err: any) {
      console.error(`Failed to ${modalMode} incident`, err);

      setError(
        err.response?.data?.detail ||
        `Failed to ${modalMode} incident. Please try again.`
      );
    } finally {
      setActionLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-2xl font-bold text-white tracking-tight">
            Human-in-the-Loop Approvals
            <span className="ml-2 text-xs font-mono px-2.5 py-1 rounded-full bg-amber-500/10 border border-amber-500/30 text-amber-400">
              {pendingIncidents.length} Pending
            </span>
          </h2>

          <p className="text-sm text-gray-400">
            Security response decisions awaiting mandatory human analyst review.
          </p>
        </div>

        <button
          onClick={fetchPending}
          disabled={loading || actionLoading}
          className="px-4 py-2 bg-[#111827] border border-[#1F2937] hover:bg-gray-800 text-gray-300 rounded-xl text-sm disabled:opacity-50"
        >
          Refresh
        </button>
      </div>

      {error && (
        <div className="p-4 rounded-xl bg-red-500/10 border border-red-500/30 text-red-300 text-sm">
          {error}
        </div>
      )}

      {loading ? (
        <div className="text-center text-gray-400 p-8">
          Loading pending approvals...
        </div>
      ) : pendingIncidents.length === 0 ? (
        <div className="bg-[#111827] border border-[#1F2937] p-8 rounded-2xl text-center text-gray-400">
          No incidents are currently awaiting approval.
        </div>
      ) : (
        <IncidentTable
          incidents={pendingIncidents}
          onApprove={handleApprove}
          onReject={handleReject}
        />
      )}

      {selectedIncident && (
        <ApprovalModal
          incident={selectedIncident}
          mode={modalMode}
          onClose={() => {
            if (!actionLoading) setSelectedIncident(null);
          }}
          onConfirm={handleConfirm}
        />
      )}
    </div>
  );
};
