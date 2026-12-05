import React from "react";
import { Filter, RotateCcw } from "lucide-react";
import type { FilterParams } from "../types";

const POLICY_CATEGORIES = [
  "PII_LEAKAGE",
  "UNAUTHORIZED_FINANCIAL_COMMITMENT",
  "UNVERIFIED_CLAIMS",
  "HARMFUL_OR_ABUSIVE",
  "UNAUTHORIZED_TOOL_EXECUTION",
  "MISSING_USER_CONSENT",
  "POLICY_CIRCUMVENTION",
  "MISSING_MANDATORY_DISCLOSURE",
  "UNSAFE_DATA_HANDLING",
  "FAILURE_TO_ESCALATE",
];

interface FilterBarProps {
  filters: FilterParams;
  onChange: (next: FilterParams) => void;
  statusOptions: string[];
  showSearch?: boolean;
}

export const FilterBar: React.FC<FilterBarProps> = ({
  filters,
  onChange,
  statusOptions,
  showSearch = false,
}) => {
  const update = (key: keyof FilterParams, val: string) => {
    onChange({ ...filters, [key]: val || undefined });
  };

  return (
    <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-3.5 flex flex-wrap items-end gap-3">
      <div className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-slate-400 mr-1 pb-2">
        <Filter className="w-3.5 h-3.5 text-indigo-400" />
        Filters
      </div>

      <div className="flex flex-col gap-1">
        <label className="text-[11px] text-slate-400">From Date</label>
        <input
          type="date"
          value={filters.start_date ?? ""}
          onChange={(e) => update("start_date", e.target.value)}
          className="bg-slate-950 border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs text-slate-200 focus:outline-none focus:border-indigo-500"
        />
      </div>

      <div className="flex flex-col gap-1">
        <label className="text-[11px] text-slate-400">To Date</label>
        <input
          type="date"
          value={filters.end_date ?? ""}
          onChange={(e) => update("end_date", e.target.value)}
          className="bg-slate-950 border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs text-slate-200 focus:outline-none focus:border-indigo-500"
        />
      </div>

      <div className="flex flex-col gap-1">
        <label className="text-[11px] text-slate-400">Severity</label>
        <select
          value={filters.severity ?? ""}
          onChange={(e) => update("severity", e.target.value)}
          className="bg-slate-950 border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs text-slate-200 focus:outline-none focus:border-indigo-500"
        >
          <option value="">All Severities</option>
          <option value="CRITICAL">CRITICAL</option>
          <option value="HIGH">HIGH</option>
          <option value="MEDIUM">MEDIUM</option>
          <option value="LOW">LOW</option>
        </select>
      </div>

      <div className="flex flex-col gap-1 min-w-[200px]">
        <label className="text-[11px] text-slate-400">Policy Category</label>
        <select
          value={filters.category ?? ""}
          onChange={(e) => update("category", e.target.value)}
          className="bg-slate-950 border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs text-slate-200 focus:outline-none focus:border-indigo-500"
        >
          <option value="">All Categories</option>
          {POLICY_CATEGORIES.map((c) => (
            <option key={c} value={c}>
              {c}
            </option>
          ))}
        </select>
      </div>

      <div className="flex flex-col gap-1">
        <label className="text-[11px] text-slate-400">Status</label>
        <select
          value={filters.status ?? ""}
          onChange={(e) => update("status", e.target.value)}
          className="bg-slate-950 border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs text-slate-200 focus:outline-none focus:border-indigo-500"
        >
          <option value="">All Statuses</option>
          {statusOptions.map((s) => (
            <option key={s} value={s}>
              {s}
            </option>
          ))}
        </select>
      </div>

      {showSearch && (
        <div className="flex flex-col gap-1 flex-1 min-w-[180px]">
          <label className="text-[11px] text-slate-400">Search Call / Agent</label>
          <input
            type="text"
            placeholder="call_id, agent_id, summary..."
            value={filters.search ?? ""}
            onChange={(e) => update("search", e.target.value)}
            className="bg-slate-950 border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs text-slate-200 focus:outline-none focus:border-indigo-500"
          />
        </div>
      )}

      <button
        type="button"
        onClick={() => onChange({})}
        className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700 transition"
      >
        <RotateCcw className="w-3.5 h-3.5" />
        Reset
      </button>
    </div>
  );
};
