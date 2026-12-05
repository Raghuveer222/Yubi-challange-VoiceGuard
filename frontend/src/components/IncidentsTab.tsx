import React, { useState } from "react";
import { CheckCircle, History, ShieldAlert } from "lucide-react";
import { transitionIncident } from "../api";
import type { Incident, IncidentStatus } from "../types";
import { IncidentStatusBadge, SeverityBadge, formatCategory } from "./Badges";

const ALLOWED_NEXT: Record<IncidentStatus, IncidentStatus[]> = {
  OPEN: ["ACKNOWLEDGED", "INVESTIGATING", "ESCALATED"],
  ACKNOWLEDGED: ["INVESTIGATING", "ESCALATED", "RESOLVED"],
  INVESTIGATING: ["ESCALATED", "RESOLVED"],
  ESCALATED: ["INVESTIGATING", "RESOLVED"],
  RESOLVED: ["INVESTIGATING"],
};

interface IncidentsTabProps {
  incidents: Incident[];
  total: number;
  onUpdated: () => void;
  onInspectCall: (callId: string) => void;
}

export const IncidentsTab: React.FC<IncidentsTabProps> = ({
  incidents,
  total,
  onUpdated,
  onInspectCall,
}) => {
  const [activeIncident, setActiveIncident] = useState<Incident | null>(null);
  const [nextStatus, setNextStatus] = useState<IncidentStatus>("ACKNOWLEDGED");
  const [actor, setActor] = useState("safety-analyst");
  const [note, setNote] = useState("");
  const [assignedTo, setAssignedTo] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const openModal = (inc: Incident) => {
    const allowed = ALLOWED_NEXT[inc.status] ?? ["ACKNOWLEDGED"];
    setActiveIncident(inc);
    setNextStatus(allowed[0]);
    setAssignedTo(inc.assigned_to ?? "");
    setNote("");
    setError(null);
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!activeIncident) return;
    setSubmitting(true);
    setError(null);
    try {
      await transitionIncident(activeIncident.incident_id, {
        new_status: nextStatus,
        actor,
        note,
        assigned_to: assignedTo || undefined,
      });
      setActiveIncident(null);
      onUpdated();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to transition incident");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="space-y-4">
      <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
          <div>
            <h3 className="text-sm font-semibold text-white flex items-center gap-2">
              <ShieldAlert className="w-4 h-4 text-rose-400" />
              Safety Incident Queue ({total.toLocaleString()})
            </h3>
            <p className="text-xs text-slate-400">
              Critical violations automatically generate incidents with enforced workflow audit trails
            </p>
          </div>
        </div>

        <div className="divide-y divide-slate-800/80">
          {incidents.length === 0 ? (
            <div className="p-8 text-center text-xs text-slate-500">
              No incidents match the selected filters.
            </div>
          ) : (
            incidents.map((inc) => (
              <div key={inc.incident_id} className="p-4 hover:bg-slate-800/30 transition space-y-2.5">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div className="flex flex-wrap items-center gap-2">
                    <SeverityBadge severity={inc.severity} />
                    <IncidentStatusBadge status={inc.status} />
                    <span className="text-xs font-semibold text-white">
                      {formatCategory(inc.policy_category)}
                    </span>
                    <button
                      type="button"
                      onClick={() => onInspectCall(inc.call_id)}
                      className="font-mono text-xs text-indigo-400 hover:underline"
                    >
                      {inc.call_id}
                    </button>
                  </div>
                  <div className="flex items-center gap-2">
                    {inc.assigned_to && (
                      <span className="text-[11px] text-slate-400">
                        Assignee: <span className="text-slate-200">{inc.assigned_to}</span>
                      </span>
                    )}
                    <button
                      type="button"
                      onClick={() => openModal(inc)}
                      className="px-3 py-1 rounded-lg text-xs font-medium bg-indigo-600 hover:bg-indigo-500 text-white transition"
                    >
                      Update Status
                    </button>
                  </div>
                </div>

                <p className="text-xs text-slate-300">{inc.summary}</p>

                <div className="bg-slate-950/70 border border-slate-800/70 rounded-lg p-2.5">
                  <div className="text-[11px] font-semibold text-slate-400 flex items-center gap-1.5 mb-1.5">
                    <History className="w-3 h-3 text-indigo-400" />
                    Audit Trail ({inc.audit_trail.length})
                  </div>
                  <div className="space-y-1">
                    {inc.audit_trail.map((tr) => (
                      <div
                        key={tr.id}
                        className="text-[11px] text-slate-400 flex flex-wrap items-center gap-2"
                      >
                        <span className="font-mono text-slate-500">
                          {new Date(tr.changed_at).toLocaleString()}
                        </span>
                        <span className="text-slate-200 font-medium">{tr.actor}</span>
                        <span>
                          {tr.previous_status ? `${tr.previous_status} → ` : ""}
                          <strong className="text-indigo-300">{tr.new_status}</strong>
                        </span>
                        <span className="text-slate-400">— {tr.note}</span>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            ))
          )}
        </div>
      </div>

      {/* Status Transition Modal */}
      {activeIncident && (
        <div className="fixed inset-0 z-50 bg-black/70 flex items-center justify-center p-4">
          <div className="bg-slate-900 border border-slate-700 rounded-xl max-w-md w-full p-5 space-y-4">
            <div className="flex items-center justify-between">
              <h4 className="text-sm font-semibold text-white">
                Transition Incident {activeIncident.incident_id.slice(0, 8)}…
              </h4>
              <IncidentStatusBadge status={activeIncident.status} />
            </div>

            {error && (
              <div className="p-2.5 rounded-lg bg-rose-950/60 border border-rose-500/40 text-xs text-rose-200">
                {error}
              </div>
            )}

            <form onSubmit={handleSubmit} className="space-y-3">
              <div>
                <label className="block text-xs text-slate-400 mb-1">New Status</label>
                <select
                  value={nextStatus}
                  onChange={(e) => setNextStatus(e.target.value as IncidentStatus)}
                  className="w-full bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-xs text-slate-200"
                >
                  {(ALLOWED_NEXT[activeIncident.status] ?? []).map((st) => (
                    <option key={st} value={st}>
                      {st}
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <label className="block text-xs text-slate-400 mb-1">Reviewer / Actor *</label>
                <input
                  type="text"
                  required
                  value={actor}
                  onChange={(e) => setActor(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-xs text-slate-200"
                />
              </div>

              <div>
                <label className="block text-xs text-slate-400 mb-1">Assigned To (Optional)</label>
                <input
                  type="text"
                  placeholder="e.g. compliance-oncall"
                  value={assignedTo}
                  onChange={(e) => setAssignedTo(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-xs text-slate-200"
                />
              </div>

              <div>
                <label className="block text-xs text-slate-400 mb-1">Audit Note *</label>
                <textarea
                  required
                  rows={3}
                  placeholder="Document investigation findings or action taken..."
                  value={note}
                  onChange={(e) => setNote(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-xs text-slate-200"
                />
              </div>

              <div className="flex justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setActiveIncident(null)}
                  className="px-3 py-1.5 rounded-lg text-xs bg-slate-800 text-slate-300 hover:bg-slate-700"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={submitting}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold bg-indigo-600 hover:bg-indigo-500 text-white disabled:opacity-50"
                >
                  <CheckCircle className="w-3.5 h-3.5" />
                  {submitting ? "Saving…" : "Commit Transition"}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
};
