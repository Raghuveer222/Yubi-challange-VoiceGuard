import { useCallback, useEffect, useState } from "react";
import {
  Activity,
  Database,
  FileSearch,
  Lock,
  RefreshCw,
  Shield,
  ShieldAlert,
  Terminal,
} from "lucide-react";
import {
  fetchCalls,
  fetchDashboardSummary,
  fetchIncidents,
  loadSampleDataset,
} from "./api";
import { CallInvestigationTab } from "./components/CallInvestigationTab";
import { FilterBar } from "./components/FilterBar";
import { IncidentsTab } from "./components/IncidentsTab";
import { InvariantsPoliciesTab } from "./components/InvariantsPoliciesTab";
import { OverviewTab } from "./components/OverviewTab";
import { SandboxTab } from "./components/SandboxTab";
import type {
  CallSummary,
  DashboardSummary,
  FilterParams,
  Incident,
} from "./types";

type TabId = "overview" | "calls" | "incidents" | "invariants" | "sandbox";

export function App() {
  const [activeTab, setActiveTab] = useState<TabId>("overview");
  const [filters, setFilters] = useState<FilterParams>({});
  const [summary, setSummary] = useState<DashboardSummary | null>(null);
  const [calls, setCalls] = useState<CallSummary[]>([]);
  const [totalCalls, setTotalCalls] = useState(0);
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [totalIncidents, setTotalIncidents] = useState(0);
  const [selectedCallId, setSelectedCallId] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [seeding, setSeeding] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadAll = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [sumRes, callsRes, incRes] = await Promise.all([
        fetchDashboardSummary(filters),
        fetchCalls(filters, 50, 0),
        fetchIncidents(filters, 50, 0),
      ]);
      setSummary(sumRes);
      setCalls(callsRes.items);
      setTotalCalls(callsRes.total);
      setIncidents(incRes.items);
      setTotalIncidents(incRes.total);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to connect to VoiceGuard API");
    } finally {
      setLoading(false);
    }
  }, [filters]);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  const handleLoadSample = async () => {
    setSeeding(true);
    try {
      await loadSampleDataset();
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load sample dataset");
    } finally {
      setSeeding(false);
    }
  };

  const inspectCall = (callId: string) => {
    setSelectedCallId(callId);
    setActiveTab("calls");
  };

  const statusOptions =
    activeTab === "incidents"
      ? ["OPEN", "ACKNOWLEDGED", "INVESTIGATING", "ESCALATED", "RESOLVED"]
      : ["PASSED", "FLAGGED", "FAILED_CRITICAL"];

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex flex-col">
      {/* Top Navbar */}
      <header className="border-b border-slate-800 bg-slate-900/90 backdrop-blur sticky top-0 z-30">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 py-3.5 flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <div className="w-9 h-9 rounded-lg bg-indigo-600/20 border border-indigo-500/40 flex items-center justify-center">
              <Shield className="w-5 h-5 text-indigo-400" />
            </div>
            <div>
              <h1 className="text-base font-bold tracking-tight text-white">
                VoiceGuard
              </h1>
              <p className="text-[11px] text-slate-400">
                AI Voice Agent Safety &amp; Invariant Verification Engine
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2">
            {summary && summary.total_calls === 0 && (
              <button
                type="button"
                onClick={handleLoadSample}
                disabled={seeding}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold bg-emerald-600 hover:bg-emerald-500 text-white transition disabled:opacity-50"
              >
                <Database className="w-3.5 h-3.5" />
                {seeding ? "Loading…" : "Load Sample Dataset"}
              </button>
            )}
            <button
              type="button"
              onClick={loadAll}
              disabled={loading}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 transition"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? "animate-spin" : ""}`} />
              Refresh
            </button>
          </div>
        </div>

        {/* Navigation Tabs */}
        <div className="max-w-7xl mx-auto px-4 sm:px-6 flex gap-1 overflow-x-auto">
          {[
            { id: "overview", label: "Overview", icon: Activity },
            { id: "calls", label: "Call Investigation", icon: FileSearch },
            { id: "incidents", label: "Incidents", icon: ShieldAlert },
            { id: "invariants", label: "Invariants & Policies", icon: Lock },
            { id: "sandbox", label: "Live Sandbox", icon: Terminal },
          ].map((tab) => {
            const Icon = tab.icon;
            const active = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                onClick={() => setActiveTab(tab.id as TabId)}
                className={`inline-flex items-center gap-2 px-4 py-2.5 text-xs font-medium border-b-2 whitespace-nowrap transition ${
                  active
                    ? "border-indigo-500 text-indigo-300"
                    : "border-transparent text-slate-400 hover:text-slate-200"
                }`}
              >
                <Icon className="w-3.5 h-3.5" />
                {tab.label}
              </button>
            );
          })}
        </div>
      </header>

      <main className="max-w-7xl w-full mx-auto px-4 sm:px-6 py-6 space-y-5 flex-1">
        {error && (
          <div className="bg-rose-950/50 border border-rose-500/40 rounded-xl p-4 text-xs text-rose-200">
            API Error: {error}
          </div>
        )}

        {(activeTab === "overview" || activeTab === "calls" || activeTab === "incidents") && (
          <FilterBar
            filters={filters}
            onChange={setFilters}
            statusOptions={statusOptions}
            showSearch={activeTab === "calls"}
          />
        )}

        {activeTab === "overview" && summary && (
          <OverviewTab
            summary={summary}
            onInspectCall={inspectCall}
            onOpenIncidents={() => setActiveTab("incidents")}
          />
        )}

        {activeTab === "calls" && (
          <CallInvestigationTab
            calls={calls}
            totalCalls={totalCalls}
            selectedCallId={selectedCallId}
            onSelectCall={setSelectedCallId}
          />
        )}

        {activeTab === "incidents" && (
          <IncidentsTab
            incidents={incidents}
            total={totalIncidents}
            onUpdated={loadAll}
            onInspectCall={inspectCall}
          />
        )}

        {activeTab === "invariants" && <InvariantsPoliciesTab />}

        {activeTab === "sandbox" && (
          <SandboxTab
            onIngested={(cid) => {
              loadAll();
              inspectCall(cid);
            }}
          />
        )}
      </main>
    </div>
  );
}

export default App;
