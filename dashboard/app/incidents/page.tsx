import Link from "next/link";
import Severity from "@/components/Severity";
import Shell from "@/components/Shell";
import { Incident, api, fmt } from "@/lib/api";

export default async function IncidentsPage() {
  const data = await api<{ items: Incident[] }>("/api/incidents");
  return (
    <Shell>
      <h1>Incidentes</h1>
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
    </Shell>
  );
}
