import Link from "next/link";
import Events from "@/components/Events";
import Severity from "@/components/Severity";
import Shell from "@/components/Shell";
import Triage from "@/components/Triage";
import { Alert, Event, api, fmt } from "@/lib/api";

export default async function AlertPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const alert = await api<Alert>(`/api/alerts/${encodeURIComponent(id)}`);
  const events = await api<{ items: Event[] }>(
    `/api/events?source_ip=${encodeURIComponent(alert.source_ip)}&limit=100`,
  );

  return (
    <Shell>
      <h1>{alert.rule_id} · {alert.rule_name}</h1>
      <div className="card">
        <dl className="grid">
          <dt>Severidade</dt><dd><Severity value={alert.severity} /></dd>
          <dt>IP de origem</dt><dd>{alert.source_ip}</dd>
          <dt>MITRE ATT&amp;CK</dt><dd>{alert.mitre_technique}</dd>
          <dt>Primeira vez</dt><dd>{fmt(alert.first_seen)}</dd>
          <dt>Última vez</dt><dd>{fmt(alert.last_seen)}</dd>
          <dt>Disparos</dt><dd>{alert.hit_count}</dd>
          <dt>Status</dt>
          <dd>{alert.status}{alert.resolution ? ` (${alert.resolution.toUpperCase()})` : ""}</dd>
          {alert.incident_id && (
            <>
              <dt>Incidente</dt>
              <dd><Link href={`/incidents/${alert.incident_id}`}>#{alert.incident_id}</Link></dd>
            </>
          )}
        </dl>
        <Triage kind="alerts" id={alert.id} status={alert.status} />
      </div>
      <h2>Últimos eventos de {alert.source_ip}</h2>
      <Events items={events.items} />
    </Shell>
  );
}
