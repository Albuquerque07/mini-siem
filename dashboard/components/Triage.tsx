"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";

type Props = { kind: "alerts" | "incidents"; id: number; status: string };

export default function Triage({ kind, id, status }: Props) {
  const router = useRouter();
  const [error, setError] = useState<string | null>(null);

  async function change(next: string, resolution?: "vp" | "fp") {
    setError(null);
    const res = await fetch(`/api/${kind}/${id}`, {
      method: "PATCH",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ status: next, resolution: resolution ?? null }),
    });
    if (!res.ok) {
      const body = (await res.json().catch(() => ({}))) as { detail?: string };
      setError(body.detail ?? `erro ${res.status}`);
      return;
    }
    router.refresh();
  }

  if (status === "fechado") return null;
  return (
    <div className="actions">
      {status === "novo" && <button onClick={() => change("investigando")}>Investigar</button>}
      <button className="primary" onClick={() => change("fechado", "vp")}>
        Fechar como VP
      </button>
      <button onClick={() => change("fechado", "fp")}>Fechar como FP</button>
      {error && <span className="error">{error}</span>}
    </div>
  );
}
