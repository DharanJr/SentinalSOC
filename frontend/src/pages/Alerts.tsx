import React, { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { AlertTriangle, Filter, Search } from 'lucide-react';
import api from '../api/client';
import { Alert } from '../types';
import { AlertCard } from '../components/AlertCard';

export const Alerts: React.FC = () => {
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [loading, setLoading] = useState(true);
  const [search, setSearch] = useState('');
  const navigate = useNavigate();

  useEffect(() => {
    const fetchAlerts = async () => {
      try {
        const response = await api.get('/alerts/');
        setAlerts(response.data);
      } catch (err) {
        console.error('Failed to fetch alerts', err);
      } finally {
        setLoading(false);
      }
    };
    fetchAlerts();
  }, []);

  const filteredAlerts = alerts.filter(
    (a) =>
      a.attack_type.toLowerCase().includes(search.toLowerCase()) ||
      a.src_ip.includes(search) ||
      a.dst_ip.includes(search)
  );

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-2xl font-bold text-white tracking-tight">Security Threat Alerts</h2>
          <p className="text-sm text-gray-400">All flagged security alerts detected by machine learning classifiers.</p>
        </div>
      </div>

      <div className="flex items-center space-x-4 bg-[#111827] p-4 rounded-xl border border-[#1F2937]">
        <div className="relative flex-1">
          <Search className="w-4 h-4 text-gray-500 absolute left-3.5 top-3" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search by attack type or IP address..."
            className="w-full bg-gray-900 border border-gray-800 rounded-lg pl-10 pr-4 py-2 text-sm text-white focus:outline-none focus:border-blue-500 font-mono"
          />
        </div>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-5">
        {filteredAlerts.map((alert) => (
          <AlertCard
            key={alert.id}
            alert={alert}
            onClick={() => navigate(`/alerts/${alert.id}`)}
          />
        ))}
      </div>
    </div>
  );
};
