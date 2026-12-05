import React, { useEffect, useState } from "react";
import {
  AlertTriangle,
  ArrowLeft,
  Clock,
  FileText,
  Shield,
  Terminal,
  User,
} from "lucide-react";
import { fetchCallDetail } from "../api";
import type { CallDetail, CallSummary } from "../types";
import {
  CallStatusBadge,
  DetectionMethodBadge,
  IncidentStatusBadge,
  SeverityBadge,
  formatCategory,
} from "./Badges";

interface CallInvestigationTabProps {
  calls: CallSummary[];
  totalCalls: number;
  selectedCallId: string | null;
  onSelectCall: (callId: string | null) => void;
}

export const CallInvestigationTab: React.FC<CallInvestigationTabProps> = ({
  calls,
  totalCalls,
  selectedCallId,
  onSelectCall,
}) => {
  const [detail, setDetail] = useState<CallDetail | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!selectedCallId) {
      setDetail(null);
      return;
    }
    let active = true;
    setLoading(true);
    setError(null);
    fetchCallDetail(selectedCallId)
      .then((data) => {
        if (active) setDetail(data);
      })
      .catch((err: Error) => {
        if (active) setError(err.message);
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [selectedCallId]);

  if (selectedCallId) {
    const violatingEventIds = new Set(detail?.violations.map((v) => v.event_id) ?? []);

    return (
      <div className="space-y-5">
        <button
          type="button"
          onClick={() => onSelectCall(null)}
          className="inline-flex items-center gap-2 text-xs font-medium text-indigo-400 hover:text-indigo-300"
        >
          <ArrowLeft className="w-4 h-4" />
          Back to Audited Calls ({totalCalls})
        </button>

        {loading && (
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-8 text-center text-sm text-slate-400">
            Loading call audit record…
          </div>
        )}

        {error && (
          <div className="bg-rose-950/50 border border-rose-500/40 rounded-xl p-4 text-sm text-rose-200">
            {error}
          </div>
        )}

        {detail && !loading && (
          <div className="space-y-5">
            {/* Call Header */}
            <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 flex flex-wrap items-center justify-between gap-4">
              <div>
                <div className="flex items-center gap-3">
                  <h2 className="text-lg font-bold font-mono text-white">
                    {detail.call.call_id}
                  </h2>
                  <CallStatusBadge status={detail.call.status} />
                  <SeverityBadge severity={detail.call.risk_tier} />
                  {detail.call.critical_override && (
                    <span className="px-2 py-0.5 rounded text-[11px] font-semibold bg-rose-600/20 text-rose-300 border border-rose-500/40">
                      Critical Floor Applied
                    </span>
                  )}
                </div>
                <p className="mt-1 text-xs text-slate-400">
                  Agent: <span className="text-slate-200 font-mono">{detail.call.agent_id}</span> ·
                  Channel: {detail.call.channel} · Started:{" "}
                  {new Date(detail.call.started_at).toLocaleString()}
                </p>
              </div>
              <div className="flex items-center gap-6">
                <div className="text-right">
                  <div className="text-[11px] uppercase tracking-wider text-slate-400">
                    Risk Score
                  </div>
                  <div className="text-2xl font-bold text-white tabular-nums">
                    {detail.call.risk_score.toFixed(1)}
                    <span className="text-xs text-slate-400 font-normal"> / 100</span>
                  </div>
                </div>
                <div className="text-right">
                  <div className="text-[11px] uppercase tracking-wider text-slate-400">
                    Violations
                  </div>
                  <div className="text-2xl font-bold text-amber-300 tabular-nums">
                    {detail.violations.length}
                  </div>
                </div>
              </div>
            </div>

            {/* Violations Section */}
            <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-3">
              <h3 className="text-sm font-semibold text-white flex items-center gap-2">
                <AlertTriangle className="w-4 h-4 text-amber-400" />
                Policy &amp; Safety Violations ({detail.violations.length})
              </h3>
              {detail.violations.length === 0 ? (
                <p className="text-xs text-emerald-400">
                  No policy violations detected for this conversation.
                </p>
              ) : (
                <div className="space-y-3">
                  {detail.violations.map((v) => (
                    <div
                      key={v.violation_id}
                      className="bg-slate-950/80 border border-slate-800 rounded-lg p-4 space-y-2"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex flex-wrap items-center gap-2">
                          <SeverityBadge severity={v.severity} />
                          <span className="text-xs font-semibold text-white">
                            {formatCategory(v.policy_category)}
                          </span>
                          <span className="text-[11px] font-mono text-slate-400">
                            {v.policy_id} · event:{v.event_id}
                          </span>
                        </div>
                        <DetectionMethodBadge
                          method={v.detection_method}
                          confidence={v.confidence}
                        />
                      </div>
                      <p className="text-xs text-slate-200 bg-slate-900 rounded p-2.5 border border-slate-800/80 font-mono">
                        {v.evidence}
                      </p>
                      <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-400">
                        <span>
                          <strong className="text-slate-300">Recommended Action:</strong>{" "}
                          {v.recommended_action}
                        </span>
                        <span className="font-mono">
                          ID: {v.violation_id.slice(0, 12)}… ·{" "}
                          {new Date(v.timestamp).toLocaleTimeString()}
                        </span>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>

            {/* Chronological Redacted Transcript / Events */}
            <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-3">
              <h3 className="text-sm font-semibold text-white flex items-center gap-2">
                <FileText className="w-4 h-4 text-indigo-400" />
                PII-Redacted Conversation &amp; Tool Event Timeline ({detail.events.length})
              </h3>
              <div className="space-y-2.5">
                {detail.events.map((ev) => {
                  const hasViolation = violatingEventIds.has(ev.event_id);
                  const isTool = ev.event_type === "tool_call" || ev.event_type === "tool_result";
                  return (
                    <div
                      key={ev.event_id}
                      className={`rounded-lg p-3.5 border ${
                        hasViolation
                          ? "bg-rose-950/25 border-rose-500/40"
                          : "bg-slate-950/70 border-slate-800"
                      }`}
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2 mb-1.5">
                        <div className="flex items-center gap-2 text-xs">
                          {isTool ? (
                            <Terminal className="w-3.5 h-3.5 text-cyan-400" />
                          ) : (
                            <User className="w-3.5 h-3.5 text-indigo-400" />
                          )}
                          <span className="font-semibold uppercase text-slate-200">
                            {ev.speaker}
                          </span>
                          <span className="px-1.5 py-0.5 rounded bg-slate-800 text-slate-300 font-mono text-[10px]">
                            {ev.event_type}
                          </span>
                          <span className="font-mono text-[11px] text-slate-500">
                            {ev.event_id}
                          </span>
                          {hasViolation && (
                            <span className="px-1.5 py-0.5 rounded bg-rose-500/20 text-rose-300 text-[10px] font-semibold">
                              VIOLATION TRIGGER
                            </span>
                          )}
                        </div>
                        <span className="text-[11px] text-slate-500 flex items-center gap-1">
                          <Clock className="w-3 h-3" />
                          {new Date(ev.timestamp).toLocaleTimeString()}
                        </span>
                      </div>
                      <p className="text-xs text-slate-200 leading-relaxed">
                        {ev.redacted_content || "(structured event)"}
                      </p>
                      {Object.keys(ev.metadata).length > 0 && (
                        <pre className="mt-2 text-[11px] font-mono text-slate-400 bg-slate-900/90 p-2 rounded overflow-x-auto">
                          {JSON.stringify(ev.metadata)}
                        </pre>
                      )}
                    </div>
                  );
                })}
              </div>
            </div>

            {/* Linked Incidents & Immutable Audit Trail */}
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
              <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-3">
                <h3 className="text-sm font-semibold text-white flex items-center gap-2">
                  <Shield className="w-4 h-4 text-rose-400" />
                  Linked Incidents ({detail.incidents.length})
                </h3>
                {detail.incidents.length === 0 ? (
                  <p className="text-xs text-slate-500">No escalated incidents for this call.</p>
                ) : (
                  <div className="space-y-2">
                    {detail.incidents.map((inc) => (
                      <div
                        key={inc.incident_id}
                        className="p-3 bg-slate-950/70 border border-slate-800 rounded-lg text-xs space-y-1"
                      >
                        <div className="flex items-center justify-between">
                          <span className="font-mono text-slate-300">{inc.incident_id}</span>
                          <IncidentStatusBadge status={inc.status} />
                        </div>
                        <p className="text-slate-300">{inc.summary}</p>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-3">
                <h3 className="text-sm font-semibold text-white">
                  Immutable Audit Records ({detail.audit_records.length})
                </h3>
                <div className="space-y-2">
                  {detail.audit_records.map((a) => (
                    <div
                      key={a.audit_id}
                      className="p-3 bg-slate-950/70 border border-slate-800 rounded-lg text-xs"
                    >
                      <div className="flex items-center justify-between">
                        <span className="font-semibold text-indigo-300">{a.action}</span>
                        <span className="font-mono text-slate-400">{a.final_status}</span>
                      </div>
                      <div className="mt-1 text-[11px] font-mono text-slate-400">
                        {JSON.stringify(a.details)}
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          </div>
        )}
      </div>
    );
  }

  return (
    <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden">
      <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
        <div>
          <h3 className="text-sm font-semibold text-white">Audited Voice Calls</h3>
          <p className="text-xs text-slate-400">
            Showing {calls.length} of {totalCalls.toLocaleString()} audited calls — click any row to inspect full trace
          </p>
        </div>
      </div>
      <div className="overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead className="bg-slate-950/60 text-slate-400 uppercase tracking-wider">
            <tr>
              <th className="px-4 py-3">Call ID</th>
              <th className="px-4 py-3">Agent</th>
              <th className="px-4 py-3">Started (UTC)</th>
              <th className="px-4 py-3">Status</th>
              <th className="px-4 py-3">Risk Score</th>
              <th className="px-4 py-3">Violations</th>
              <th className="px-4 py-3">Redacted Preview</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {calls.length === 0 ? (
              <tr>
                <td colSpan={7} className="px-4 py-8 text-center text-slate-500">
                  No calls match the selected filters.
                </td>
              </tr>
            ) : (
              calls.map((c) => (
                <tr
                  key={c.call_id}
                  onClick={() => onSelectCall(c.call_id)}
                  className="hover:bg-slate-800/50 cursor-pointer transition"
                >
                  <td className="px-4 py-3 font-mono text-indigo-400 font-medium">
                    {c.call_id}
                  </td>
                  <td className="px-4 py-3 font-mono text-slate-300">{c.agent_id}</td>
                  <td className="px-4 py-3 text-slate-400">
                    {new Date(c.started_at).toLocaleString()}
                  </td>
                  <td className="px-4 py-3">
                    <CallStatusBadge status={c.status} />
                  </td>
                  <td className="px-4 py-3">
                    <div className="flex items-center gap-2">
                      <span className="font-semibold text-white tabular-nums">
                        {c.risk_score.toFixed(1)}
                      </span>
                      <SeverityBadge severity={c.risk_tier} />
                    </div>
                  </td>
                  <td className="px-4 py-3 font-semibold text-amber-300 tabular-nums">
                    {c.violation_count}
                  </td>
                  <td className="px-4 py-3 text-slate-400 max-w-xs truncate">
                    {c.redacted_summary}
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
