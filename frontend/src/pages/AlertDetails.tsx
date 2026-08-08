import React, { useEffect, useState } from 'react';
import { useParams, useNavigate } from 'react-router-dom';
import { ArrowLeft, ShieldAlert, AlertTriangle, Cpu, Network } from 'lucide-react';
import api from '../api/client';
import { Alert } from '../types';

export const AlertDetails: React.FC = () => {
  const { id } = useParams<{ id: string }>();
  const [alert, setAlert] = useState<Alert | null>(null);
  const [loading, setLoading] = useState(true);
  const navigate = useNavigate();

  useEffect(() => {
    const fetchAlert = async () => {
      try {
        const response = await api.get(`/alerts/${id}`);
        setAlert(response.data);
      } catch (err) {
        console.error('Failed to fetch alert details', err);
      } finally {
        setLoading(false);
      }
    };
    if (id) fetchAlert();
  }, [id]);

  if (loading) {
    return <div className="text-gray-400 text-sm py-8 font-mono">Loading alert telemetry...</div>;
  }

  if (!alert) {
    return <div className="text-red-400 text-sm py-8 font-mono">Alert document not found.</div>;
  }

  return (
    <div className="space-y-6">
      <button
        onClick={() => navigate('/alerts')}
        className="flex items-center space-x-2 text-sm text-gray-400 hover:text-white transition-colors"
      >
        <ArrowLeft className="w-4 h-4" />
        <span>Back to Alerts</span>
      </button>

      <div className="bg-[#111827] border border-[#1F2937] p-6 rounded-2xl">
        <div className="flex items-center justify-between pb-6 border-b border-gray-800">
          <div className="flex items-center space-x-4">
            <span className="p-3 bg-amber-500/10 text-amber-400 rounded-xl border border-amber-500/20">
              <AlertTriangle className="w-6 h-6" />
            </span>
            <div>
              <h2 className="text-xl font-bold text-white">{alert.attack_type}</h2>
              <p className="text-xs text-gray-400 font-mono mt-0.5">Alert ID: #{alert.id}</p>
            </div>
          </div>
          <span className="px-3 py-1 bg-blue-500/10 text-blue-400 border border-blue-500/30 rounded-full text-xs font-mono">
            Status: {alert.status}
          </span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-6 mt-6">
          <div className="space-y-4">
            <h3 className="text-sm font-semibold text-gray-300 flex items-center gap-2">
              <Network className="w-4 h-4 text-blue-400" /> Network Flow Information
            </h3>
            <div className="p-4 rounded-xl bg-gray-900/60 border border-gray-800 space-y-2 font-mono text-xs">
              <div className="flex justify-between">
                <span className="text-gray-500">Source Host IP:</span>
                <span className="text-blue-400">{alert.src_ip}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-gray-500">Destination Host IP:</span>
                <span className="text-blue-400">{alert.dst_ip}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-gray-500">Timestamp:</span>
                <span className="text-gray-300">{new Date(alert.timestamp).toLocaleString()}</span>
              </div>
            </div>
          </div>

          <div className="space-y-4">
            <h3 className="text-sm font-semibold text-gray-300 flex items-center gap-2">
              <Cpu className="w-4 h-4 text-purple-400" /> Detection Classifier Results
            </h3>
            <div className="p-4 rounded-xl bg-gray-900/60 border border-gray-800 space-y-2 font-mono text-xs">
              <div className="flex justify-between">
                <span className="text-gray-500">ML Confidence Score:</span>
                <span className="text-emerald-400 font-bold">{(alert.confidence_score * 100).toFixed(1)}%</span>
              </div>
              <div className="flex justify-between">
                <span className="text-gray-500">Classification Model:</span>
                <span className="text-gray-300">RandomForest Classifier</span>
              </div>
              <div className="flex justify-between">
                <span className="text-gray-500">Dataset Origin:</span>
                <span className="text-gray-300">CICIDS2017 Feature Pipeline</span>
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
