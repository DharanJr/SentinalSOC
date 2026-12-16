
import React, { useEffect, useState } from 'react';
import {
  AlertTriangle,
  ShieldAlert,
  Clock,
  CheckCircle,
  ShieldCheck,
  XCircle,
  RefreshCw,
} from 'lucide-react';
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  ResponsiveContainer,
  Cell,
} from 'recharts';

import api from '../api/client';
import { DashboardSummary, Alert } from '../types';
import { AlertCard } from '../components/AlertCard';

export const Dashboard: React.FC = () => {
  const [summary, setSummary] = useState<DashboardSummary | null>(null);
  const [recentAlerts, setRecentAlerts] = useState<Alert[]>([]);
  const [loading, setLoading] = useState(true);

  const fetchData = async () => {
    setLoading(true);

    // Fetch dashboard summary independently.
    try {
      const sumRes = await api.get('/dashboard/summary');
      setSummary(sumRes.data);
    } catch (err) {
      console.error('Failed to fetch dashboard summary:', err);
    }

    // Fetch recent alerts independently.
    try {
      const alertsRes = await api.get('/alerts/?limit=6');
      setRecentAlerts(alertsRes.data);
    } catch (err) {
      console.error('Failed to fetch recent alerts:', err);
    }

    setLoading(false);
  };

  useEffect(() => {
    fetchData();
  }, []);

  const chartData = [
    {
      name: 'Total Alerts',
      value: summary?.total_alerts ?? 0,
      color: '#3B82F6',
    },
    {
      name: 'Incidents',
      value: summary?.total_incidents ?? 0,
      color: '#8B5CF6',
    },
    {
      name: 'Pending Review',
      value: summary?.pending_approval ?? 0,
      color: '#F59E0B',
    },
    {
      name: 'Approved (Simulated)',
      value: summary?.approved_simulated ?? 0,
      color: '#3B82F6',
    },
    {
      name: 'Rejected',
      value: summary?.rejected ?? 0,
      color: '#EF4444',
    },
    {
      name: 'Auto Decisions (Simulated)',
      value: summary?.auto_resolved ?? 0,
      color: '#10B981',
    },
  ];

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-2xl font-bold text-white tracking-tight">
            Security Operations Dashboard
          </h2>
          <p className="text-sm text-gray-400">
            Real-time threat monitoring and autonomous decision pipeline metrics.
          </p>
        </div>

        <button
          onClick={fetchData}
          disabled={loading}
          className="flex items-center space-x-2 px-4 py-2 bg-[#111827] border border-[#1F2937] hover:bg-gray-800 text-gray-300 rounded-xl text-sm transition-colors disabled:opacity-50"
        >
          <RefreshCw
            className={`w-4 h-4 ${loading ? 'animate-spin' : ''}`}
          />
          <span>Refresh</span>
        </button>
      </div>

      {/* Summary Cards */}
      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-5">
        <div className="bg-[#111827] border border-[#1F2937] p-6 rounded-2xl">
          <div className="flex items-center justify-between mb-4">
            <span className="text-xs font-semibold text-gray-400 uppercase tracking-wider">
              Total Alerts
            </span>
            <span className="p-2 bg-blue-500/10 text-blue-400 rounded-lg border border-blue-500/20">
              <AlertTriangle className="w-5 h-5" />
            </span>
          </div>
          <p className="text-3xl font-bold font-mono text-white">
            {summary?.total_alerts ?? 0}
          </p>
        </div>

        <div className="bg-[#111827] border border-[#1F2937] p-6 rounded-2xl">
          <div className="flex items-center justify-between mb-4">
            <span className="text-xs font-semibold text-gray-400 uppercase tracking-wider">
              Total Incidents
            </span>
            <span className="p-2 bg-purple-500/10 text-purple-400 rounded-lg border border-purple-500/20">
              <ShieldAlert className="w-5 h-5" />
            </span>
          </div>
          <p className="text-3xl font-bold font-mono text-white">
            {summary?.total_incidents ?? 0}
          </p>
        </div>

        <div className="bg-[#111827] border border-[#1F2937] p-6 rounded-2xl">
          <div className="flex items-center justify-between mb-4">
            <span className="text-xs font-semibold text-gray-400 uppercase tracking-wider">
              Pending Review
            </span>
            <span className="p-2 bg-amber-500/10 text-amber-400 rounded-lg border border-amber-500/20">
              <Clock className="w-5 h-5" />
            </span>
          </div>
          <p className="text-3xl font-bold font-mono text-amber-400">
            {summary?.pending_approval ?? 0}
          </p>
        </div>

        <div className="bg-[#111827] border border-[#1F2937] p-6 rounded-2xl">
          <div className="flex items-center justify-between mb-4">
            <span className="text-xs font-semibold text-gray-400 uppercase tracking-wider">
              Approved (Simulated)
            </span>
            <span className="p-2 bg-blue-500/10 text-blue-400 rounded-lg border border-blue-500/20">
              <ShieldCheck className="w-5 h-5" />
            </span>
          </div>
          <p className="text-3xl font-bold font-mono text-blue-300">
            {summary?.approved_simulated ?? 0}
          </p>
        </div>

        <div className="bg-[#111827] border border-[#1F2937] p-6 rounded-2xl">
          <div className="flex items-center justify-between mb-4">
            <span className="text-xs font-semibold text-gray-400 uppercase tracking-wider">
              Rejected
            </span>
            <span className="p-2 bg-red-500/10 text-red-400 rounded-lg border border-red-500/20">
              <XCircle className="w-5 h-5" />
            </span>
          </div>
          <p className="text-3xl font-bold font-mono text-red-400">
            {summary?.rejected ?? 0}
          </p>
        </div>

        <div className="bg-[#111827] border border-[#1F2937] p-6 rounded-2xl">
          <div className="flex items-center justify-between mb-4">
            <span className="text-xs font-semibold text-gray-400 uppercase tracking-wider">
              Auto Decisions (Simulated)
            </span>
            <span className="p-2 bg-emerald-500/10 text-emerald-400 rounded-lg border border-emerald-500/20">
              <CheckCircle className="w-5 h-5" />
            </span>
          </div>
          <p className="text-3xl font-bold font-mono text-emerald-400">
            {summary?.auto_resolved ?? 0}
          </p>
        </div>
      </div>

      {/* Threat Decision Pipeline Chart */}
      <div className="bg-[#111827] border border-[#1F2937] p-6 rounded-2xl">
        <h3 className="text-base font-semibold text-white mb-6">
          Threat Decision Pipeline Overview
        </h3>

        <div className="h-64 w-full">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart
              data={chartData}
              margin={{ top: 10, right: 30, left: 0, bottom: 0 }}
            >
              <XAxis
                dataKey="name"
                stroke="#6B7280"
                fontSize={12}
                tickLine={false}
              />
              <YAxis
                stroke="#6B7280"
                fontSize={12}
                tickLine={false}
              />
              <Tooltip
                contentStyle={{
                  backgroundColor: '#1F2937',
                  borderColor: '#374151',
                  borderRadius: '8px',
                }}
                itemStyle={{ color: '#F3F4F6' }}
              />
              <Bar dataKey="value" radius={[6, 6, 0, 0]}>
                {chartData.map((entry, index) => (
                  <Cell key={`cell-${index}`} fill={entry.color} />
                ))}
              </Bar>
            </BarChart>
          </ResponsiveContainer>
        </div>
      </div>

      {/* Recent Alerts */}
      <div>
        <h3 className="text-lg font-semibold text-white mb-4">
          Recent Flagged Threat Alerts
        </h3>

        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-5">
          {recentAlerts.map((alert) => (
            <AlertCard key={alert.id} alert={alert} />
          ))}
        </div>
      </div>
    </div>
  );
};
