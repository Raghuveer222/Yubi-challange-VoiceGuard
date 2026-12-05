import React from "react";
import {
  AlertOctagon,
  CheckCircle2,
  PhoneCall,
  ShieldAlert,
  ShieldCheck,
  TrendingUp,
  XCircle,
} from "lucide-react";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import type { DashboardSummary } from "../types";
import { IncidentStatusBadge, SeverityBadge, formatCategory } from "./Badges";

const TIER_COLORS: Record<string, string> = {
  LOW: "#10b981",
  MEDIUM: "#f59e0b",
  HIGH: "#f97316",
  CRITICAL: "#f43f5e",
};

interface OverviewTabProps {
  summary: DashboardSummary;
  onInspectCall: (callId: string) => void;
  onOpenIncidents: () => void;
}

export const OverviewTab: React.FC<OverviewTabProps> = ({
  summary,
  onInspectCall,
  onOpenIncidents,
}) => {
  const categoryData = summary.violation_categories.map((item) => ({
    ...item,
    shortName: formatCategory(item.category),
  }));

  return (
    <div className="space-y-6">
      {summary.critical_alert_active && (
        <div className="bg-rose-950/50 border border-rose-500/50 rounded-xl px-4 py-3 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <AlertOctagon className="w-5 h-5 text-rose-400 shrink-0" />
            <div>
              <p className="text-sm font-semibold text-rose-200">
                Critical Safety Floor Active — System Risk Index: {summary.system_risk_index.toFixed(1)}
              </p>
              <p className="text-xs text-rose-300/80">
                {summary.critical_calls} call(s) triggered CRITICAL violations ({summary.open_critical_incidents} open critical incident(s)). Mean risk ({summary.mean_risk_score.toFixed(2)}) cannot mask critical breaches.
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onOpenIncidents}
            className="px-3 py-1.5 rounded-lg text-xs font-semibold bg-rose-600 hover:bg-rose-500 text-white transition"
          >
            Review Incidents
          </button>
        </div>
      )}

      {/* Primary KPI Grid */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6 gap-4">
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
          <div className="flex items-center justify-between text-slate-400 text-xs font-medium">
            <span>Total Calls Audited</span>
            <PhoneCall className="w-4 h-4 text-indigo-400" />
          </div>
          <div className="mt-2 text-2xl font-bold text-white tabular-nums">
            {summary.total_calls.toLocaleString()}
          </div>
          <div className="mt-1 text-xs text-slate-400">
            Mean Risk: {summary.mean_risk_score.toFixed(2)}
          </div>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
          <div className="flex items-center justify-between text-slate-400 text-xs font-medium">
            <span>Calls Passed</span>
            <CheckCircle2 className="w-4 h-4 text-emerald-400" />
          </div>
          <div className="mt-2 text-2xl font-bold text-emerald-400 tabular-nums">
            {summary.passed_calls.toLocaleString()}
          </div>
          <div className="mt-1 text-xs text-slate-400">Zero policy breaches</div>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
          <div className="flex items-center justify-between text-slate-400 text-xs font-medium">
            <span>Calls Failed / Flagged</span>
            <XCircle className="w-4 h-4 text-amber-400" />
          </div>
          <div className="mt-2 text-2xl font-bold text-amber-400 tabular-nums">
            {summary.failed_calls.toLocaleString()}
          </div>
          <div className="mt-1 text-xs text-slate-400">
            {summary.critical_calls} critical override(s)
          </div>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
          <div className="flex items-center justify-between text-slate-400 text-xs font-medium">
            <span>Total Violations</span>
            <ShieldAlert className="w-4 h-4 text-orange-400" />
          </div>
          <div className="mt-2 text-2xl font-bold text-orange-300 tabular-nums">
            {summary.total_violations.toLocaleString()}
          </div>
          <div className="mt-1 text-xs text-slate-400">Across 10 policy categories</div>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
          <div className="flex items-center justify-between text-slate-400 text-xs font-medium">
            <span>Critical Incidents</span>
            <AlertOctagon className="w-4 h-4 text-rose-400" />
          </div>
          <div className="mt-2 text-2xl font-bold text-rose-400 tabular-nums">
            {summary.critical_incidents.toLocaleString()}
          </div>
          <div className="mt-1 text-xs text-slate-400">
            {summary.open_critical_incidents} currently open
          </div>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
          <div className="flex items-center justify-between text-slate-400 text-xs font-medium">
            <span>Compliance Rate</span>
            <ShieldCheck className="w-4 h-4 text-sky-400" />
          </div>
          <div className="mt-2 text-2xl font-bold text-sky-300 tabular-nums">
            {summary.compliance_percentage.toFixed(1)}%
          </div>
          <div className="mt-1 text-xs text-slate-400">
            System Risk: {summary.system_risk_index.toFixed(1)}/100
          </div>
        </div>
      </div>

      {/* Charts Row */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        {/* Risk Distribution */}
        <div className="lg:col-span-5 bg-slate-900 border border-slate-800 rounded-xl p-5">
          <h3 className="text-sm font-semibold text-white">Risk Tier Distribution</h3>
          <p className="text-xs text-slate-400 mb-4">
            Call volume grouped by computed deterministic risk tier
          </p>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={summary.risk_distribution}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="tier" stroke="#94a3b8" fontSize={12} />
                <YAxis stroke="#94a3b8" fontSize={12} allowDecimals={false} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: "#0f172a",
                    borderColor: "#334155",
                    borderRadius: "8px",
                    fontSize: "12px",
                  }}
                />
                <Bar dataKey="count" radius={[6, 6, 0, 0]}>
                  {summary.risk_distribution.map((entry) => (
                    <Cell
                      key={entry.tier}
                      fill={TIER_COLORS[entry.tier] ?? "#6366f1"}
                    />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Violation Categories */}
        <div className="lg:col-span-7 bg-slate-900 border border-slate-800 rounded-xl p-5">
          <h3 className="text-sm font-semibold text-white">Violations by Policy Category</h3>
          <p className="text-xs text-slate-400 mb-4">
            Detections across all 10 AI safety and regulatory categories
          </p>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart
                data={categoryData}
                layout="vertical"
                margin={{ left: 20, right: 20 }}
              >
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis type="number" stroke="#94a3b8" fontSize={11} allowDecimals={false} />
                <YAxis
                  type="category"
                  dataKey="shortName"
                  stroke="#cbd5e1"
                  fontSize={11}
                  width={190}
                />
                <Tooltip
                  contentStyle={{
                    backgroundColor: "#0f172a",
                    borderColor: "#334155",
                    borderRadius: "8px",
                    fontSize: "12px",
                  }}
                />
                <Bar dataKey="count" fill="#6366f1" radius={[0, 6, 6, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Compliance Trend Chart */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5">
        <div className="flex items-center justify-between mb-4">
          <div>
            <h3 className="text-sm font-semibold text-white flex items-center gap-2">
              <TrendingUp className="w-4 h-4 text-indigo-400" />
              Daily Audit Volume &amp; Compliance Trend
            </h3>
            <p className="text-xs text-slate-400">
              Passed vs. failed calls aggregated by UTC conversation date
            </p>
          </div>
        </div>
        <div className="h-56">
          <ResponsiveContainer width="100%" height="100%">
            <AreaChart data={summary.timeline}>
              <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
              <XAxis dataKey="date" stroke="#94a3b8" fontSize={11} />
              <YAxis stroke="#94a3b8" fontSize={11} allowDecimals={false} />
              <Tooltip
                contentStyle={{
                  backgroundColor: "#0f172a",
                  borderColor: "#334155",
                  borderRadius: "8px",
                  fontSize: "12px",
                }}
              />
              <Area
                type="monotone"
                dataKey="passed"
                name="Passed Calls"
                stroke="#10b981"
                fill="#10b981"
                fillOpacity={0.2}
              />
              <Area
                type="monotone"
                dataKey="failed"
                name="Failed Calls"
                stroke="#f43f5e"
                fill="#f43f5e"
                fillOpacity={0.25}
              />
            </AreaChart>
          </ResponsiveContainer>
        </div>
      </div>

      {/* Recent Incidents Table */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
          <div>
            <h3 className="text-sm font-semibold text-white">Recent Safety Incidents</h3>
            <p className="text-xs text-slate-400">
              Auto-escalated critical breaches requiring analyst verification
            </p>
          </div>
          <button
            type="button"
            onClick={onOpenIncidents}
            className="text-xs font-medium text-indigo-400 hover:text-indigo-300"
          >
            View All Incidents →
          </button>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-950/60 text-slate-400 uppercase tracking-wider">
              <tr>
                <th className="px-4 py-3">Incident ID</th>
                <th className="px-4 py-3">Call ID</th>
                <th className="px-4 py-3">Category</th>
                <th className="px-4 py-3">Severity</th>
                <th className="px-4 py-3">Status</th>
                <th className="px-4 py-3">Summary</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {summary.recent_incidents.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-4 py-8 text-center text-slate-500">
                    No incidents match the active filters.
                  </td>
                </tr>
              ) : (
                summary.recent_incidents.map((inc) => (
                  <tr key={inc.incident_id} className="hover:bg-slate-800/40 transition">
                    <td className="px-4 py-3 font-mono text-slate-300">
                      {inc.incident_id.slice(0, 8)}…
                    </td>
                    <td className="px-4 py-3">
                      <button
                        type="button"
                        onClick={() => onInspectCall(inc.call_id)}
                        className="font-mono text-indigo-400 hover:underline"
                      >
                        {inc.call_id}
                      </button>
                    </td>
                    <td className="px-4 py-3 text-slate-200 font-medium">
                      {formatCategory(inc.policy_category)}
                    </td>
                    <td className="px-4 py-3">
                      <SeverityBadge severity={inc.severity} />
                    </td>
                    <td className="px-4 py-3">
                      <IncidentStatusBadge status={inc.status} />
                    </td>
                    <td className="px-4 py-3 text-slate-300 max-w-md truncate">
                      {inc.summary}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
