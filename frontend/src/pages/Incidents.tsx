import React, { useEffect, useState } from 'react';
import { ShieldAlert, RefreshCw } from 'lucide-react';
import api from '../api/client';
import { Incident } from '../types';
import { IncidentTable } from '../components/IncidentTable';
import { ApprovalModal } from '../components/ApprovalModal';

export const Incidents: React.FC = () => {
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [loading, setLoading] = useState(true);
  const [selectedIncident, setSelectedIncident] = useState<Incident | null>(null);
  const [modalMode, setModalMode] = useState<'approve' | 'reject'>('approve');

  const fetchIncidents = async () => {
    setLoading(true);
    try {
      const response = await api.get('/incidents');
      setIncidents(response.data);
    } catch (err) {
      console.error('Failed to fetch incidents', err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchIncidents();
  }, []);

  const handleApproveClick = (id: string) => {
    const inc = incidents.find((i) => i.id === id);
    if (inc) {
      setSelectedIncident(inc);
      setModalMode('approve');
    }
  };

  const handleRejectClick = (id: string) => {
    const inc = incidents.find((i) => i.id === id);
    if (inc) {
      setSelectedIncident(inc);
      setModalMode('reject');
    }
  };

  const handleModalConfirm = async (incidentId: string, comments: string) => {
    try {
      const endpoint = modalMode === 'approve' ? `/incidents/${incidentId}/approve` : `/incidents/${incidentId}/reject`;
      await api.post(endpoint, { analyst: 'analyst1' });
      setSelectedIncident(null);
      fetchIncidents();
    } catch (err) {
      console.error(`Failed to ${modalMode} incident`, err);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-2xl font-bold text-white tracking-tight">Security Incident Operations</h2>
          <p className="text-sm text-gray-400">
            Autonomous decision pipeline outcomes, network attack paths, and human analyst reviews.
          </p>
        </div>
        <button
          onClick={fetchIncidents}
          className="flex items-center space-x-2 px-4 py-2 bg-[#111827] border border-[#1F2937] hover:bg-gray-800 text-gray-300 rounded-xl text-sm transition-colors"
        >
          <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin' : ''}`} />
          <span>Refresh</span>
        </button>
      </div>

      <IncidentTable
        incidents={incidents}
        onApprove={handleApproveClick}
        onReject={handleRejectClick}
      />

      {selectedIncident && (
        <ApprovalModal
          incident={selectedIncident}
          mode={modalMode}
          onClose={() => setSelectedIncident(null)}
          onConfirm={handleModalConfirm}
        />
      )}
    </div>
  );
};
