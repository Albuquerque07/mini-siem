import Link from "next/link";
import Pager from "@/components/Pager";
import Shell from "@/components/Shell";
import Severity from "@/components/Severity";
import { Alert, ApiError, PAGE_SIZE, api, fmt, pageOffset } from "@/lib/api";

type Search = Promise<Record<string, string | undefined>>;
const FILTERS = ["status", "rule_id", "severity", "source_ip"] as const;

export default async function AlertsPage({ searchParams }: { searchParams: Search }) {
  const params = await searchParams;
  const query = new URLSearchParams();
  for (const key of FILTERS) if (params[key]) query.set(key, params[key]);
  const offset = pageOffset(params.offset);

  // Filtro inválido (IP malformado) volta como 422: mostra o motivo em vez da página de erro.
  let data: { items: Alert[]; total: number } = { items: [], total: 0 };
  let error: string | null = null;
  try {
    data = await api(`/api/alerts?${query}&limit=${PAGE_SIZE}&offset=${offset}`);
  } catch (err) {
    if (!(err instanceof ApiError) || err.status !== 422) throw err;
    error = err.detail;
  }

  return (
    <Shell>
      <h1>Alertas <span className="muted">({data.total})</span></h1>
      <form className="filters">
        <select name="status" defaultValue={params.status ?? ""}>
          <option value="">todos os status</option>
          <option value="novo">novo</option>
          <option value="investigando">investigando</option>
          <option value="fechado">fechado</option>
        </select>
        <select name="severity" defaultValue={params.severity ?? ""}>
          <option value="">todas as severidades</option>
          {["critica", "alta", "media", "baixa"].map((s) => (
            <option key={s} value={s}>{s}</option>
          ))}
        </select>
        <input name="rule_id" placeholder="regra (R03)" defaultValue={params.rule_id ?? ""} />
        <input name="source_ip" placeholder="IP de origem" defaultValue={params.source_ip ?? ""} />
        <button>Filtrar</button>
      </form>
      {error && <p className="error">{error}</p>}
      <table>
        <thead>
          <tr>
            <th>Regra</th><th>Severidade</th><th>IP</th><th>MITRE</th>
            <th>Disparos</th><th>Última vez</th><th>Status</th>
          </tr>
        </thead>
        <tbody>
          {data.items.map((a) => (
            <tr key={a.id}>
              <td><Link href={`/alerts/${a.id}`}>{a.rule_id} · {a.rule_name}</Link></td>
              <td><Severity value={a.severity} /></td>
              <td>{a.source_ip}</td>
              <td>{a.mitre_technique}</td>
              <td>{a.hit_count}</td>
              <td>{fmt(a.last_seen)}</td>
              <td>{a.status}{a.resolution ? ` (${a.resolution.toUpperCase()})` : ""}</td>
            </tr>
          ))}
          {data.items.length === 0 && (
            <tr><td colSpan={7} className="muted">Nenhum alerta.</td></tr>
          )}
        </tbody>
      </table>
      <Pager total={data.total} offset={offset} query={query} path="/" />
    </Shell>
  );
}
