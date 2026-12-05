import React, { useEffect, useState } from "react";
import { CheckCircle2, RefreshCw, ShieldCheck, XCircle } from "lucide-react";
import { fetchPolicies, verifyInvariants } from "../api";
import type { InvariantVerifyResponse } from "../types";
import { SeverityBadge, formatCategory } from "./Badges";

export const InvariantsPoliciesTab: React.FC = () => {
  const [invariants, setInvariants] = useState<InvariantVerifyResponse | null>(null);
  const [policies, setPolicies] = useState<Record<string, unknown> | null>(null);
  const [conflicts, setConflicts] = useState<string[]>([]);
  const [loading, setLoading] = useState(false);

  const runVerification = async () => {
    setLoading(true);
    try {
      const [invData, polData] = await Promise.all([verifyInvariants(), fetchPolicies()]);
      setInvariants(invData);
      setPolicies(polData.config);
      setConflicts(polData.conflicts);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    runVerification();
  }, []);

  const rules = (policies?.rules as Array<Record<string, unknown>> | undefined) ?? [];
  const riskScoring = policies?.risk_scoring as Record<string, unknown> | undefined;

  return (
    <div className="space-y-6">
      {/* Live Invariant Verification */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="text-sm font-semibold text-white flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-emerald-400" />
              Non-Negotiable System Invariants
            </h3>
            <p className="text-xs text-slate-400">
              Live database audit verifying all 9 safety, idempotency, and auditability invariants
            </p>
          </div>
          <button
            type="button"
            onClick={runVerification}
            disabled={loading}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold bg-indigo-600 hover:bg-indigo-500 text-white disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? "animate-spin" : ""}`} />
            Re-Verify All Invariants
          </button>
        </div>

        {invariants && (
          <div className="space-y-2.5">
            <div
              className={`p-3 rounded-lg border text-xs font-semibold ${
                invariants.all_passed
                  ? "bg-emerald-950/40 border-emerald-500/40 text-emerald-300"
                  : "bg-rose-950/40 border-rose-500/40 text-rose-300"
              }`}
            >
              {invariants.passed_count} / {invariants.total_count} Invariants Verified
            </div>
            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
              {invariants.checks.map((chk) => (
                <div
                  key={chk.name}
                  className="bg-slate-950/80 border border-slate-800 rounded-lg p-3.5 space-y-1.5"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-xs font-semibold text-white">
                      {chk.name}
                    </span>
                    {chk.passed ? (
                      <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
                    ) : (
                      <XCircle className="w-4 h-4 text-rose-400 shrink-0" />
                    )}
                  </div>
                  <p className="text-[11px] text-slate-400">{chk.detail}</p>
                  <div className="text-[10px] font-mono text-slate-500">
                    Checked records: {chk.checked_count.toLocaleString()}
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}
      </div>

      {/* Active Policy Rules & Risk Weights */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="text-sm font-semibold text-white">
              Active Policy Engine Rules ({rules.length})
            </h3>
            <p className="text-xs text-slate-400">
              Distinguishes deterministic rule detectors from uncalibrated heuristic indicators
            </p>
          </div>
          {riskScoring && (
            <div className="text-[11px] font-mono text-slate-300 bg-slate-950 border border-slate-800 px-3 py-1.5 rounded-lg">
              Critical Floor: {String(riskScoring.critical_score_floor)} · Decay:{" "}
              {String(riskScoring.repeat_decay_factor)}
            </div>
          )}
        </div>

        {conflicts.length > 0 && (
          <div className="p-3 rounded-lg bg-amber-950/40 border border-amber-500/40 text-xs text-amber-200">
            Policy conflicts resolved: {conflicts.join("; ")}
          </div>
        )}

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-950/60 text-slate-400 uppercase tracking-wider">
              <tr>
                <th className="px-3 py-2.5">Policy ID</th>
                <th className="px-3 py-2.5">Category</th>
                <th className="px-3 py-2.5">Severity</th>
                <th className="px-3 py-2.5">Method</th>
                <th className="px-3 py-2.5">Description</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {rules.map((r) => (
                <tr key={String(r.policy_id)}>
                  <td className="px-3 py-2.5 font-mono text-indigo-300">
                    {String(r.policy_id)}
                  </td>
                  <td className="px-3 py-2.5 font-medium text-slate-200">
                    {formatCategory(String(r.category))}
                  </td>
                  <td className="px-3 py-2.5">
                    <SeverityBadge severity={String(r.severity)} />
                  </td>
                  <td className="px-3 py-2.5 font-mono text-[11px] text-slate-300">
                    {String(r.detection_method)}
                  </td>
                  <td className="px-3 py-2.5 text-slate-400">{String(r.description)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
