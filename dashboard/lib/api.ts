import { cookies } from "next/headers";
import { redirect } from "next/navigation";

const API_URL = process.env.API_URL ?? "http://api:8000";

export type Alert = {
  id: number;
  rule_id: string;
  rule_name: string;
  severity: string;
  mitre_technique: string;
  source_ip: string;
  first_seen: string;
  last_seen: string;
  hit_count: number;
  incident_id: number | null;
  status: string;
  resolution: string | null;
};

export type Incident = {
  id: number;
  correlation_id: string;
  title: string;
  severity: string;
  mitre_techniques: string[];
  source_ip: string;
  first_seen: string;
  last_seen: string;
  status: string;
  resolution: string | null;
  alerts?: Alert[];
};

export type Event = {
  id: number;
  ts: string;
  source_ip: string;
  http_method: string;
  url_original: string;
  url_decoded2: string;
  status: number;
  response_bytes: number;
  user_agent: string;
  referer: string;
};

// Chamada feita no servidor do painel, repassando o cookie de sessão do usuário.
export async function api<T>(path: string): Promise<T> {
  const cookieHeader = (await cookies()).toString();
  const res = await fetch(`${API_URL}${path}`, {
    headers: { cookie: cookieHeader },
    cache: "no-store",
  });
  if (res.status === 401) redirect("/login");
  if (res.status === 404) throw new Error("não encontrado");
  if (!res.ok) throw new Error(`API respondeu ${res.status}`);
  return (await res.json()) as T;
}

export function fmt(ts: string): string {
  return new Date(ts).toISOString().replace("T", " ").slice(0, 19) + " UTC";
}
