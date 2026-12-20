export type Finding = {
  id: string;
  level: string;
  service: string;
  vendor: string;
  asset: string;
  component: string;
  owner: string;
  state: string;
  rating: string;
  reason: string;
  action: string;
  proof: string;
  relation: string;
  services: string[];
  refs: string[];
  next: string[];
  override: boolean;
  parts: Record<string, number | null>;
  inputs: Record<string, number | null>;
};
export type Asset = {
  id: string;
  host: string;
  service: string;
  kind: string;
  owner: string;
  env: string;
  labels: string;
  vendor: string;
  confidence: number;
  source: string;
  ip: string;
  auth: string;
  api: string;
  certificate: string;
  hosting: string;
  evidence: string;
  hash: string;
};
export type Component = {
  id: string;
  name: string;
  version: string | null;
  asset: string;
  vendor: string;
  services: string[];
  status: string;
  license: string;
  relation: string;
  patched: boolean;
  prerequisite: boolean;
};
export type Diff = { id: string; kind: string; detail: string };
export type State = {
  revision: number;
  snapshot: number;
  date: string;
  role: string;
  storage: string;
  provider: string;
  scope: string;
  teams: string[];
  stale: boolean;
  findings: Finding[];
  assets: Asset[];
  components: Component[];
  vendors: Record<string, string[]>;
  changes: Diff[];
  overlayChanges: Diff[];
  overlay: Record<string, string | null>;
  catalog?: {
    digest: string;
    count: number;
    sample: boolean;
    newest: string;
    oldest: string;
    monthly: Record<string, number>;
  };
  analytics: {
    history: {
      date: string;
      findings: number;
      critical: number;
      assets: number;
    }[];
    new: string[];
    absent: string[];
    suppliers: {
      vendor: string;
      services: number;
      active: number;
      critical: number;
      review: number;
    }[];
  };
  events: { stamp: string; role: string; action: string; detail: string }[];
  signals: {
    id: string;
    title: string;
    date: string;
    confidence: number;
    vendor: string;
    status: string;
    source: string;
    finding: string;
  }[];
  ingestion: { duplicates: number; excluded: number };
  metrics: {
    environment: Record<
      string,
      { correct: number; total: number; recall: number; abstentions: number }
    >;
    applicability: Record<
      string,
      { tp: number; fp: number; unknown_correct: number; precision: number }
    >;
  };
};
export type Answer = {
  answer: string;
  mode: string;
  refs: string[];
  trace: string[];
  revision: number;
  cards?: { id: string; sources: string[] }[];
};
let token = "";
export async function request<T>(op: string, body: object = {}): Promise<T> {
  const res = await fetch("/api/" + op, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Session": token },
    body: JSON.stringify(body),
  });
  const out = await res.json();
  if (!res.ok) throw Error(out.error || "Request failed");
  return out;
}
export async function session(role = "Analyst", pin = "") {
  const result = await request<{ token: string }>("session", { role, pin });
  token = result.token;
  return request<State>("state");
}
export const active = (f: Finding) => !["Closed", "Accepted"].includes(f.state);
export const levels = ["Critical", "High", "Medium", "Low", "Review"];
export const palette = ["#df5268", "#f28c50", "#ecbd48", "#28aa97", "#9482d5"];
