import React from 'react';
import { ShieldAlert, CheckCircle, XCircle, Clock } from 'lucide-react';
import { Incident } from '../types';

interface IncidentTableProps {
  incidents: Incident[];
  onApprove?: (id: string) => void;
  onReject?: (id: string) => void;
}

export const IncidentTable: React.FC<IncidentTableProps> = ({ incidents, onApprove, onReject }) => {
  return (
    <div className="bg-[#111827] border border-[#1F2937] rounded-xl overflow-hidden shadow-sm">
      <div className="overflow-x-auto">
        <table className="w-full text-left text-sm text-gray-300">
          <thead className="bg-[#1A2234] text-xs uppercase tracking-wider text-gray-400 font-mono border-b border-[#1F2937]">
            <tr>
              <th className="px-6 py-4">Incident ID</th>
              <th className="px-6 py-4">Attack Path</th>
              <th className="px-6 py-4">Action</th>
              <th className="px-6 py-4">Risk Score</th>
              <th className="px-6 py-4">Decision</th>
              <th className="px-6 py-4 text-right">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-gray-800/60">
            {incidents.length === 0 ? (
              <tr>
                <td colSpan={6} className="px-6 py-8 text-center text-gray-500 font-mono">
                  No incident records found.
                </td>
              </tr>
            ) : (
              incidents.map((incident) => (
                <tr key={incident.id} className="hover:bg-gray-800/30 transition-colors">
                  <td className="px-6 py-4 font-mono font-medium text-white">
                    #{incident.id.slice(-6)}
                  </td>
                  <td className="px-6 py-4 font-mono text-xs text-blue-400">
                    {Array.isArray(incident.attack_path)
                      ? incident.attack_path.join(' → ')
                      : incident.attack_path}
                  </td>
                  <td className="px-6 py-4">
                    <span className="px-2.5 py-1 rounded bg-gray-800 border border-gray-700 text-xs font-mono text-gray-200">
                      {incident.recommended_action}
                    </span>
                  </td>
                  <td className="px-6 py-4 font-mono text-xs font-semibold">
                    <span
                      className={
                        incident.risk_score > 0.5
                          ? 'text-red-400'
                          : incident.risk_score > 0.2
                          ? 'text-amber-400'
                          : 'text-emerald-400'
                      }
                    >
                      {incident.risk_score}
                    </span>
                  </td>
                  <td className="px-6 py-4">
                    <span
                      className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs font-medium border ${
                        incident.decision === 'AUTO_EXECUTED'
                          ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30'
                          : incident.decision === 'PENDING_APPROVAL'
                          ? 'bg-amber-500/10 text-amber-400 border-amber-500/30'
                          : incident.decision === 'APPROVED_AND_EXECUTED'
                          ? 'bg-blue-500/10 text-blue-400 border-blue-500/30'
                          : 'bg-red-500/10 text-red-400 border-red-500/30'
                      }`}
                    >
                      {incident.decision === 'AUTO_EXECUTED' && <CheckCircle className="w-3.5 h-3.5" />}
                      {incident.decision === 'PENDING_APPROVAL' && <Clock className="w-3.5 h-3.5" />}
                      {incident.decision === 'REJECTED' && <XCircle className="w-3.5 h-3.5" />}
                      {incident.decision}
                    </span>
                  </td>
                  <td className="px-6 py-4 text-right space-x-2">
                    {incident.decision === 'PENDING_APPROVAL' && onApprove && onReject ? (
                      <>
                        <button
                          onClick={() => onApprove(incident.id)}
                          className="px-3 py-1 bg-emerald-600 hover:bg-emerald-500 text-white rounded text-xs font-medium transition-colors"
                        >
                          Approve
                        </button>
                        <button
                          onClick={() => onReject(incident.id)}
                          className="px-3 py-1 bg-red-600/20 hover:bg-red-600/30 text-red-400 border border-red-500/30 rounded text-xs font-medium transition-colors"
                        >
                          Reject
                        </button>
                      </>
                    ) : (
                      <span className="text-xs text-gray-500 italic">No action needed</span>
                    )}
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
};
