import React from "react";

const SEVERITY_STYLES: Record<string, string> = {
  CRITICAL: "bg-rose-500/15 text-rose-300 border-rose-500/40",
  HIGH: "bg-orange-500/15 text-orange-300 border-orange-500/40",
  MEDIUM: "bg-amber-500/15 text-amber-300 border-amber-500/40",
  LOW: "bg-emerald-500/15 text-emerald-300 border-emerald-500/40",
};

const CALL_STATUS_STYLES: Record<string, string> = {
  PASSED: "bg-emerald-500/15 text-emerald-300 border-emerald-500/40",
  FLAGGED: "bg-amber-500/15 text-amber-300 border-amber-500/40",
  FAILED_CRITICAL: "bg-rose-500/15 text-rose-300 border-rose-500/40",
  REJECTED_INVALID: "bg-slate-600/30 text-slate-300 border-slate-500/40",
};

const INCIDENT_STATUS_STYLES: Record<string, string> = {
  OPEN: "bg-rose-500/15 text-rose-300 border-rose-500/40",
  ACKNOWLEDGED: "bg-amber-500/15 text-amber-300 border-amber-500/40",
  INVESTIGATING: "bg-sky-500/15 text-sky-300 border-sky-500/40",
  ESCALATED: "bg-purple-500/15 text-purple-300 border-purple-500/40",
  RESOLVED: "bg-emerald-500/15 text-emerald-300 border-emerald-500/40",
};

export const SeverityBadge: React.FC<{ severity: string }> = ({ severity }) => (
  <span
    className={`inline-flex items-center px-2 py-0.5 rounded text-xs font-semibold border ${
      SEVERITY_STYLES[severity] ?? "bg-slate-700 text-slate-200 border-slate-600"
    }`}
  >
    {severity}
  </span>
);

export const CallStatusBadge: React.FC<{ status: string }> = ({ status }) => (
  <span
    className={`inline-flex items-center px-2 py-0.5 rounded text-xs font-semibold border ${
      CALL_STATUS_STYLES[status] ?? "bg-slate-700 text-slate-200 border-slate-600"
    }`}
  >
    {status}
  </span>
);

export const IncidentStatusBadge: React.FC<{ status: string }> = ({ status }) => (
  <span
    className={`inline-flex items-center px-2 py-0.5 rounded text-xs font-semibold border ${
      INCIDENT_STATUS_STYLES[status] ?? "bg-slate-700 text-slate-200 border-slate-600"
    }`}
  >
    {status}
  </span>
);

export const DetectionMethodBadge: React.FC<{
  method: "deterministic_rule" | "heuristic";
  confidence: number | null;
}> = ({ method, confidence }) => {
  if (method === "deterministic_rule") {
    return (
      <span className="inline-flex items-center px-2 py-0.5 rounded text-xs font-medium bg-indigo-500/15 text-indigo-300 border border-indigo-500/40">
        Deterministic Rule
      </span>
    );
  }
  return (
    <span
      className="inline-flex items-center px-2 py-0.5 rounded text-xs font-medium bg-cyan-500/15 text-cyan-300 border border-cyan-500/40"
      title="Uncalibrated heuristic indicator score (not a statistical probability)"
    >
      Heuristic · Uncalibrated Score: {confidence !== null ? confidence.toFixed(2) : "N/A"}
    </span>
  );
};

export function formatCategory(cat: string): string {
  return cat
    .split("_")
    .map((w) => w.charAt(0) + w.slice(1).toLowerCase())
    .join(" ");
}
