"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";

type Props = { kind: "alerts" | "incidents"; id: number; status: string };

export default function Triage({ kind, id, status }: Props) {
  const router = useRouter();
  const [error, setError] = useState<string | null>(null);
  const [pending, setPending] = useState(false);

  async function change(next: string, resolution?: "vp" | "fp") {
    // Sem isto, um duplo clique manda a mesma transição duas vezes e a segunda volta 409.
    if (pending) return;
    setPending(true);
    setError(null);
    try {
      const res = await fetch(`/api/${kind}/${id}`, {
        method: "PATCH",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ status: next, resolution: resolution ?? null }),
      });
      if (res.status === 401) {
        router.push("/login");
        return;
      }
      if (!res.ok) {
        const body = (await res.json().catch(() => ({}))) as { detail?: string };
        setError(body.detail ?? `erro ${res.status}`);
        return;
      }
      router.refresh();
    } catch {
      setError("sem resposta do servidor");
    } finally {
      setPending(false);
    }
  }

  if (status === "fechado") return null;
  return (
    <div className="actions">
      {status === "novo" && <button disabled={pending} onClick={() => change("investigando")}>Investigar</button>}
      <button className="primary" disabled={pending} onClick={() => change("fechado", "vp")}>
        Fechar como VP
      </button>
      <button disabled={pending} onClick={() => change("fechado", "fp")}>Fechar como FP</button>
      {error && <span className="error">{error}</span>}
    </div>
  );
}
