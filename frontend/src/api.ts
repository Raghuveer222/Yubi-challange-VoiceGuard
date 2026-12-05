import type {
  CallDetail,
  CallSummary,
  DashboardSummary,
  FilterParams,
  Incident,
  IncidentStatus,
  InvariantVerifyResponse,
} from "./types";

const API_BASE = "";

function buildQuery(params: Record<string, string | number | undefined>): string {
  const qs = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined && value !== "") {
      qs.set(key, String(value));
    }
  }
  const str = qs.toString();
  return str ? `?${str}` : "";
}

async function fetchJson<T>(url: string, options?: RequestInit): Promise<T> {
  const res = await fetch(`${API_BASE}${url}`, {
    headers: { "Content-Type": "application/json" },
    ...options,
  });
  if (!res.ok) {
    const body = await res.json().catch(() => ({ detail: res.statusText }));
    throw new Error(body.detail || `Request failed (${res.status})`);
  }
  return res.json() as Promise<T>;
}

export function fetchDashboardSummary(filters: FilterParams): Promise<DashboardSummary> {
  const qs = buildQuery({
    start_date: filters.start_date ? `${filters.start_date}T00:00:00Z` : undefined,
    end_date: filters.end_date ? `${filters.end_date}T23:59:59Z` : undefined,
    severity: filters.severity,
    category: filters.category,
    status: filters.status,
  });
  return fetchJson<DashboardSummary>(`/api/v1/dashboard/summary${qs}`);
}

export function fetchCalls(
  filters: FilterParams,
  limit = 50,
  offset = 0
): Promise<{ total: number; limit: number; offset: number; items: CallSummary[] }> {
  const qs = buildQuery({
    start_date: filters.start_date ? `${filters.start_date}T00:00:00Z` : undefined,
    end_date: filters.end_date ? `${filters.end_date}T23:59:59Z` : undefined,
    severity: filters.severity,
    category: filters.category,
    status: filters.status,
    search: filters.search,
    limit,
    offset,
  });
  return fetchJson(`/api/v1/calls${qs}`);
}

export function fetchCallDetail(callId: string): Promise<CallDetail> {
  return fetchJson<CallDetail>(`/api/v1/calls/${encodeURIComponent(callId)}`);
}

export function fetchIncidents(
  filters: FilterParams,
  limit = 50,
  offset = 0
): Promise<{ total: number; limit: number; offset: number; items: Incident[] }> {
  const qs = buildQuery({
    start_date: filters.start_date ? `${filters.start_date}T00:00:00Z` : undefined,
    end_date: filters.end_date ? `${filters.end_date}T23:59:59Z` : undefined,
    severity: filters.severity,
    category: filters.category,
    status: filters.status,
    limit,
    offset,
  });
  return fetchJson(`/api/v1/incidents${qs}`);
}

export function transitionIncident(
  incidentId: string,
  body: {
    new_status: IncidentStatus;
    actor: string;
    note: string;
    assigned_to?: string;
  }
): Promise<Incident> {
  return fetchJson<Incident>(
    `/api/v1/incidents/${encodeURIComponent(incidentId)}/transition`,
    {
      method: "POST",
      body: JSON.stringify(body),
    }
  );
}

export function verifyInvariants(): Promise<InvariantVerifyResponse> {
  return fetchJson<InvariantVerifyResponse>("/api/v1/invariants/verify");
}

export function fetchPolicies(): Promise<{
  config: Record<string, unknown>;
  conflicts: string[];
}> {
  return fetchJson("/api/v1/policies");
}

export function ingestCallPayload(payload: unknown): Promise<Record<string, unknown>> {
  return fetchJson("/api/v1/calls/ingest", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export function loadSampleDataset(): Promise<{
  submitted: number;
  accepted: number;
  rejected: number;
  idempotent_replays: number;
}> {
  return fetchJson("/api/v1/demo/load-sample", { method: "POST" });
}
