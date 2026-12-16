
import React, { useEffect, useState } from 'react';
import { RefreshCw } from 'lucide-react';
import api from '../api/client';
import { Incident } from '../types';
import { IncidentTable } from '../components/IncidentTable';
import { ApprovalModal } from '../components/ApprovalModal';
import { useAuth } from '../context/AuthContext';

export const Incidents: React.FC = () => {
  const { user } = useAuth();

  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [actionLoading, setActionLoading] = useState(false);
  const [selectedIncident, setSelectedIncident] = useState<Incident | null>(null);
  const [modalMode, setModalMode] = useState<'approve' | 'reject'>('approve');

  const fetchIncidents = async () => {
    setLoading(true);
    setError('');

    try {
      const response = await api.get('/incidents/');
      setIncidents(response.data);
    } catch (err) {
      console.error('Failed to fetch incidents', err);
      setError('Unable to load incidents. Please try again.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchIncidents();
  }, []);

  const handleApproveClick = (id: string) => {
    const incident = incidents.find((item) => item.id === id);

    if (incident?.decision === 'PENDING_APPROVAL') {
      setSelectedIncident(incident);
      setModalMode('approve');
    }
  };

  const handleRejectClick = (id: string) => {
    const incident = incidents.find((item) => item.id === id);

    if (incident?.decision === 'PENDING_APPROVAL') {
      setSelectedIncident(incident);
      setModalMode('reject');
    }
  };

  const handleModalConfirm = async (
    incidentId: string,
    _comments: string
  ) => {
    if (actionLoading) return;

    setActionLoading(true);
    setError('');

    try {
      const endpoint =
        modalMode === 'approve'
          ? `/incidents/${incidentId}/approve`
          : `/incidents/${incidentId}/reject`;

      await api.post(endpoint);

      setSelectedIncident(null);
      await fetchIncidents();
    } catch (err: any) {
      console.error(`Failed to ${modalMode} incident`, err);

      const message =
        err.response?.data?.detail ||
        `Failed to ${modalMode} incident. Please try again.`;

      setError(message);
    } finally {
      setActionLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-2xl font-bold text-white tracking-tight">
            Security Incident Operations
          </h2>
          <p className="text-sm text-gray-400">
            Autonomous decision pipeline outcomes, network attack paths, and human analyst reviews.
          </p>
        </div>

        <button
          onClick={fetchIncidents}
          disabled={loading || actionLoading}
          className="flex items-center space-x-2 px-4 py-2 bg-[#111827] border border-[#1F2937] hover:bg-gray-800 text-gray-300 rounded-xl text-sm transition-colors disabled:opacity-50"
        >
          <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin' : ''}`} />
          <span>Refresh</span>
        </button>
      </div>

      {error && (
        <div className="p-4 rounded-xl bg-red-500/10 border border-red-500/30 text-red-300 text-sm">
          {error}
        </div>
      )}

      {loading ? (
        <div className="text-center text-gray-400 p-8">
          Loading incidents...
        </div>
      ) : (
        <IncidentTable
          incidents={incidents}
          onApprove={handleApproveClick}
          onReject={handleRejectClick}
        />
      )}

      {selectedIncident && (
        <ApprovalModal
          incident={selectedIncident}
          mode={modalMode}
          onClose={() => {
            if (!actionLoading) setSelectedIncident(null);
          }}
          onConfirm={handleModalConfirm}
        />
      )}
    </div>
  );
};
