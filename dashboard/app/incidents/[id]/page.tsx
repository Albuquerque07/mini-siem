import Link from "next/link";
import Events from "@/components/Events";
import Severity from "@/components/Severity";
import Shell from "@/components/Shell";
import Triage from "@/components/Triage";
import { Event, Incident, api, fmt } from "@/lib/api";

export default async function IncidentPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const inc = await api<Incident>(`/api/incidents/${encodeURIComponent(id)}`);
  const events = await api<{ items: Event[] }>(
    `/api/events?source_ip=${encodeURIComponent(inc.source_ip)}&limit=100`,
  );

  return (
    <Shell>
      <h1>{inc.correlation_id} · {inc.title}</h1>
      <div className="card">
        <dl className="grid">
          <dt>Severidade</dt><dd><Severity value={inc.severity} /></dd>
          <dt>IP de origem</dt><dd>{inc.source_ip}</dd>
          <dt>MITRE ATT&amp;CK</dt><dd>{inc.mitre_techniques.join(" → ")}</dd>
          <dt>Primeira vez</dt><dd>{fmt(inc.first_seen)}</dd>
          <dt>Última vez</dt><dd>{fmt(inc.last_seen)}</dd>
          <dt>Status</dt>
          <dd>{inc.status}{inc.resolution ? ` (${inc.resolution.toUpperCase()})` : ""}</dd>
        </dl>
        <Triage kind="incidents" id={inc.id} status={inc.status} />
      </div>
      <h2>Alertas do incidente</h2>
      <table>
        <thead><tr><th>Regra</th><th>MITRE</th><th>Primeira vez</th><th>Disparos</th><th>Status</th></tr></thead>
        <tbody>
          {(inc.alerts ?? []).map((a) => (
            <tr key={a.id}>
              <td><Link href={`/alerts/${a.id}`}>{a.rule_id} · {a.rule_name}</Link></td>
              <td>{a.mitre_technique}</td>
              <td>{fmt(a.first_seen)}</td>
              <td>{a.hit_count}</td>
              <td>{a.status}</td>
            </tr>
          ))}
        </tbody>
      </table>
      <h2>Últimos eventos de {inc.source_ip}</h2>
      <Events items={events.items} />
    </Shell>
  );
}
