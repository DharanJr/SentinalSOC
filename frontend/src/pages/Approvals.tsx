import React, { useEffect, useState } from 'react';
import { CheckSquare, Clock } from 'lucide-react';
import api from '../api/client';
import { Incident } from '../types';
import { IncidentTable } from '../components/IncidentTable';
import { ApprovalModal } from '../components/ApprovalModal';

export const Approvals: React.FC = () => {
  const [pendingIncidents, setPendingIncidents] = useState<Incident[]>([]);
  const [loading, setLoading] = useState(true);
  const [selectedIncident, setSelectedIncident] = useState<Incident | null>(null);
  const [modalMode, setModalMode] = useState<'approve' | 'reject'>('approve');

  const fetchPending = async () => {
    setLoading(true);
    try {
      const response = await api.get('/incidents/pending');
      setPendingIncidents(response.data);
    } catch (err) {
      console.error('Failed to fetch pending approval incidents', err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchPending();
  }, []);

  const handleApprove = (id: string) => {
    const inc = pendingIncidents.find((i) => i.id === id);
    if (inc) {
      setSelectedIncident(inc);
      setModalMode('approve');
    }
  };

  const handleReject = (id: string) => {
    const inc = pendingIncidents.find((i) => i.id === id);
    if (inc) {
      setSelectedIncident(inc);
      setModalMode('reject');
    }
  };

  const handleConfirm = async (incidentId: string, comments: string) => {
    try {
      const endpoint = modalMode === 'approve' ? `/incidents/${incidentId}/approve` : `/incidents/${incidentId}/reject`;
      await api.post(endpoint, { analyst: 'analyst1' });
      setSelectedIncident(null);
      fetchPending();
    } catch (err) {
      console.error(`Failed to ${modalMode} incident`, err);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-2xl font-bold text-white tracking-tight flex items-center gap-2">
            Human-in-the-Loop Approvals
            <span className="text-xs font-mono px-2.5 py-1 rounded-full bg-amber-500/10 border border-amber-500/30 text-amber-400">
              {pendingIncidents.length} Pending
            </span>
          </h2>
          <p className="text-sm text-gray-400">
            High-risk mitigation actions escalated to human analysts for mandatory sign-off.
          </p>
        </div>
      </div>

      <IncidentTable
        incidents={pendingIncidents}
        onApprove={handleApprove}
        onReject={handleReject}
      />

      {selectedIncident && (
        <ApprovalModal
          incident={selectedIncident}
          mode={modalMode}
          onClose={() => setSelectedIncident(null)}
          onConfirm={handleConfirm}
        />
      )}
    </div>
  );
};
