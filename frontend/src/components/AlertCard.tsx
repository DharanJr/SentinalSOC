import React from 'react';
import { AlertTriangle, ArrowRight } from 'lucide-react';
import { Alert } from '../types';

interface AlertCardProps {
  alert: Alert;
  onClick?: () => void;
}

export const AlertCard: React.FC<AlertCardProps> = ({ alert, onClick }) => {
  const confidencePct = Math.round(alert.confidence_score * 100);

  return (
    <div
      onClick={onClick}
      className="bg-[#111827] border border-[#1F2937] hover:border-gray-700 rounded-xl p-5 transition-all duration-200 hover:shadow-lg hover:shadow-blue-500/5 cursor-pointer"
    >
      <div className="flex items-start justify-between mb-3">
        <div className="flex items-center space-x-2">
          <span className="p-2 rounded-lg bg-amber-500/10 text-amber-400 border border-amber-500/20">
            <AlertTriangle className="w-4 h-4" />
          </span>
          <div>
            <h4 className="font-semibold text-white text-base">{alert.attack_type}</h4>
            <p className="text-xs text-gray-400 font-mono">{new Date(alert.timestamp).toLocaleString()}</p>
          </div>
        </div>

        <span
          className={`text-xs px-2.5 py-1 rounded-full font-medium font-mono border ${
            alert.status === 'NEW'
              ? 'bg-blue-500/10 text-blue-400 border-blue-500/30'
              : alert.status === 'INVESTIGATING'
              ? 'bg-amber-500/10 text-amber-400 border-amber-500/30'
              : 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30'
          }`}
        >
          {alert.status}
        </span>
      </div>

      <div className="flex items-center justify-between text-sm py-2 px-3 bg-gray-900/50 rounded-lg border border-gray-800 font-mono mb-3">
        <span className="text-gray-300">{alert.src_ip}</span>
        <ArrowRight className="w-4 h-4 text-gray-500" />
        <span className="text-gray-300">{alert.dst_ip}</span>
      </div>

      <div className="flex items-center justify-between text-xs text-gray-400">
        <span>Detection Confidence</span>
        <span className="font-mono font-semibold text-blue-400">{confidencePct}%</span>
      </div>
    </div>
  );
};
