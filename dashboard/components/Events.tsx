import { Event, fmt } from "@/lib/api";

// Tudo aqui vem do atacante (URL, User-Agent). O React escapa texto por padrão:
// <script> no User-Agent aparece como texto, nunca como HTML.
export default function Events({ items }: { items: Event[] }) {
  return (
    <table>
      <thead>
        <tr><th>Horário</th><th>Método</th><th>URL (decodificada)</th><th>Status</th><th>User-Agent</th></tr>
      </thead>
      <tbody>
        {items.map((e) => (
          <tr key={e.id}>
            <td>{fmt(e.ts)}</td>
            <td>{e.http_method}</td>
            <td className="wrap">{e.url_decoded2}</td>
            <td>{e.status}</td>
            <td className="wrap">{e.user_agent}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}
