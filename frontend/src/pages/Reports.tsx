
import React, { useEffect, useState } from 'react';
import { FileText, Calendar, Sparkles } from 'lucide-react';
import api from '../api/client';
import { Incident } from '../types';

export const Reports: React.FC = () => {
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  useEffect(() => {
    const fetchIncidents = async () => {
      try {
        const response = await api.get('/incidents/');
        setIncidents(response.data);
      } catch (err) {
        console.error('Failed to fetch incident reports', err);
        setError('Unable to load incident reports. Please try again.');
      } finally {
        setLoading(false);
      }
    };

    fetchIncidents();
  }, []);

  const reportedIncidents = incidents.filter(
    (incident) =>
      typeof incident.report_text === 'string' &&
      incident.report_text.trim().length > 0
  );

  const decisionLabel = (decision: Incident['decision']) => {
    switch (decision) {
      case 'PENDING_APPROVAL': return 'Pending analyst review';
      case 'APPROVED_SIMULATED': return 'Approved (simulated; no response action executed)';
      case 'AUTO_EXECUTED': return 'Auto decision (simulated; no response action executed)';
      case 'REJECTED': return 'Rejected';
      case 'APPROVED_AND_EXECUTED': return 'Legacy state (unverified execution)';
      default: return 'Unknown decision';
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-2xl font-bold text-white tracking-tight">
          AI Incident Reports
        </h2>
        <p className="text-sm text-gray-400">
          Incident summaries containing detection results, investigation
          findings, recommended responses, and decision details.
        </p>
      </div>

      <div className="grid grid-cols-1 gap-6">
        {loading ? (
          <div className="bg-[#111827] border border-[#1F2937] p-8 rounded-2xl text-center text-gray-400 font-mono">
            Loading reports...
          </div>
        ) : error ? (
          <div className="bg-[#111827] border border-red-500/30 p-8 rounded-2xl text-center text-red-400">
            {error}
          </div>
        ) : reportedIncidents.length === 0 ? (
          <div className="bg-[#111827] border border-[#1F2937] p-8 rounded-2xl text-center text-gray-500 font-mono">
            No incident reports generated yet.
          </div>
        ) : (
          reportedIncidents.map((incident) => (
            <div
              key={incident.id}
              className="bg-[#111827] border border-[#1F2937] rounded-2xl p-6 space-y-4"
            >
              <div className="flex items-start justify-between border-b border-gray-800 pb-4">
                <div className="flex items-center space-x-3">
                  <span className="p-2.5 bg-blue-600/10 text-blue-400 border border-blue-500/20 rounded-xl">
                    <FileText className="w-5 h-5" />
                  </span>

                  <div>
                    <h3 className="text-lg font-bold text-white">
                      Incident #{incident.id}
                    </h3>
                    <p className="text-xs text-gray-400 font-mono flex items-center gap-1.5 mt-0.5">
                      <Calendar className="w-3.5 h-3.5 text-gray-500" />
                      {new Date(incident.created_at).toLocaleString()}
                    </p>
                  </div>
                </div>

                <span className="inline-flex items-center gap-1.5 text-xs px-3 py-1 bg-purple-500/10 border border-purple-500/30 text-purple-300 rounded-full font-mono">
                  <Sparkles className="w-3.5 h-3.5" />
                  AI-Assisted Analysis
                </span>
              </div>

              <div>
                <h4 className="text-xs font-semibold text-gray-400 uppercase tracking-wider mb-1">
                  Incident Report Details
                </h4>

                <p className="text-sm text-gray-200 leading-relaxed bg-gray-900/40 p-4 rounded-xl border border-gray-800 font-mono whitespace-pre-wrap break-words">
                  {String(incident.report_text || '').replace(
                    /^Decision: .*$/m,
                    `Decision: ${decisionLabel(incident.decision)}`
                  )}
                </p>
              </div>

              <div className="flex items-center justify-between text-xs text-gray-400 pt-2 border-t border-gray-800 font-mono">
                <span>
                  Proposed Response (Simulation Only):{' '}
                  <strong className="text-white">
                    {incident.recommended_action || 'Not specified'}
                  </strong>
                </span>

                <span>
                  Decision Status:{' '}
                  <strong className={incident.decision === 'REJECTED' ? 'text-red-400' : incident.decision === 'PENDING_APPROVAL' ? 'text-amber-400' : 'text-blue-300'}>
                    {decisionLabel(incident.decision)}
                  </strong>
                </span>
              </div>
            </div>
          ))
        )}
      </div>
    </div>
  );
};
