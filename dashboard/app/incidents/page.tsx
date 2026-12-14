import Link from "next/link";
import Pager from "@/components/Pager";
import Severity from "@/components/Severity";
import Shell from "@/components/Shell";
import { Incident, PAGE_SIZE, api, fmt, pageOffset } from "@/lib/api";

type Search = Promise<Record<string, string | undefined>>;

export default async function IncidentsPage({ searchParams }: { searchParams: Search }) {
  const offset = pageOffset((await searchParams).offset);
  const data = await api<{ items: Incident[]; total: number }>(
    `/api/incidents?limit=${PAGE_SIZE}&offset=${offset}`,
  );
  return (
    <Shell>
      <h1>Incidentes <span className="muted">({data.total})</span></h1>
      <table>
        <thead>
          <tr><th>Correlação</th><th>Severidade</th><th>IP</th><th>MITRE</th><th>Última vez</th><th>Status</th></tr>
        </thead>
        <tbody>
          {data.items.map((i) => (
            <tr key={i.id}>
              <td><Link href={`/incidents/${i.id}`}>{i.correlation_id} · {i.title}</Link></td>
              <td><Severity value={i.severity} /></td>
              <td>{i.source_ip}</td>
              <td>{i.mitre_techniques.join(" → ")}</td>
              <td>{fmt(i.last_seen)}</td>
              <td>{i.status}{i.resolution ? ` (${i.resolution.toUpperCase()})` : ""}</td>
            </tr>
          ))}
          {data.items.length === 0 && (
            <tr><td colSpan={6} className="muted">Nenhum incidente.</td></tr>
          )}
        </tbody>
      </table>
      <Pager total={data.total} offset={offset} query={new URLSearchParams()} path="/incidents" />
    </Shell>
  );
}
