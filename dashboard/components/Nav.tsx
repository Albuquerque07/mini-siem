"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";

export default function Nav({ user }: { user: string }) {
  const router = useRouter();
  async function logout() {
    await fetch("/api/logout", { method: "POST" });
    router.push("/login");
  }
  return (
    <header>
      <strong>mini-siem</strong>
      <Link href="/">Alertas</Link>
      <Link href="/incidents">Incidentes</Link>
      <span className="spacer" />
      <span className="muted">{user}</span>
      <button onClick={logout}>Sair</button>
    </header>
  );
}
