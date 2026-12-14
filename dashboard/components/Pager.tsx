import Link from "next/link";
import { PAGE_SIZE } from "@/lib/api";

type Props = { total: number; offset: number; query: URLSearchParams; path: string };

export default function Pager({ total, offset, query, path }: Props) {
  if (total <= PAGE_SIZE) return null;
  const href = (o: number) => {
    const q = new URLSearchParams(query);
    if (o > 0) q.set("offset", String(o));
    else q.delete("offset");
    const s = q.toString();
    return s ? `${path}?${s}` : path;
  };
  const last = Math.min(offset + PAGE_SIZE, total);
  return (
    <nav className="pager">
      {offset > 0 ? <Link href={href(Math.max(offset - PAGE_SIZE, 0))}>← anteriores</Link> : <span />}
      <span className="muted">{offset + 1}–{last} de {total}</span>
      {last < total ? <Link href={href(offset + PAGE_SIZE)}>próximos →</Link> : <span />}
    </nav>
  );
}
