import React from 'react';
import { Settings as SettingsIcon, Database, Cpu, ShieldCheck } from 'lucide-react';
import { useAuth } from '../context/AuthContext';

export const Settings: React.FC = () => {
  const { user } = useAuth();

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-2xl font-bold text-white tracking-tight">System Settings & Architecture Status</h2>
        <p className="text-sm text-gray-400">SentinelSOC platform configurations and database driver parameters.</p>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        <div className="bg-[#111827] border border-[#1F2937] p-6 rounded-2xl space-y-4">
          <h3 className="text-base font-semibold text-white flex items-center gap-2">
            <Database className="w-5 h-5 text-blue-400" /> MongoDB Persistence Engine
          </h3>
          <div className="p-4 rounded-xl bg-gray-900/60 border border-gray-800 space-y-2 text-xs font-mono">
            <div className="flex justify-between">
              <span className="text-gray-500">Async Driver:</span>
              <span className="text-emerald-400">Motor (PyMongo AsyncIO)</span>
            </div>
            <div className="flex justify-between">
              <span className="text-gray-500">Database Name:</span>
              <span className="text-gray-200">sentinelsoc</span>
            </div>
            <div className="flex justify-between">
              <span className="text-gray-500">Active Collections:</span>
              <span className="text-blue-400">users, alerts, incidents, reports, approvals</span>
            </div>
          </div>
        </div>

        <div className="bg-[#111827] border border-[#1F2937] p-6 rounded-2xl space-y-4">
          <h3 className="text-base font-semibold text-white flex items-center gap-2">
            <Cpu className="w-5 h-5 text-purple-400" /> Autonomous Decision Pipeline
          </h3>
          <div className="p-4 rounded-xl bg-gray-900/60 border border-gray-800 space-y-2 text-xs font-mono">
            <div className="flex justify-between">
              <span className="text-gray-500">Threat Classifier:</span>
              <span className="text-gray-200">RandomForest (CICIDS2017)</span>
            </div>
            <div className="flex justify-between">
              <span className="text-gray-500">Graph Analysis:</span>
              <span className="text-gray-200">NetworkX Directed Graph</span>
            </div>
            <div className="flex justify-between">
              <span className="text-gray-500">Auto-Execution Rule:</span>
              <span className="text-emerald-400">Deterministic Rule Engine</span>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
