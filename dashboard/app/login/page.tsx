"use client";

import { useRouter } from "next/navigation";
import { FormEvent, useState } from "react";

export default function LoginPage() {
  const router = useRouter();
  const [error, setError] = useState<string | null>(null);

  async function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = new FormData(e.currentTarget);
    const res = await fetch("/api/login", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ username: form.get("username"), password: form.get("password") }),
    });
    if (res.ok) {
      router.push("/");
      router.refresh();
    } else {
      const body = (await res.json().catch(() => ({}))) as { detail?: string };
      setError(body.detail ?? "falha no login");
    }
  }

  return (
    <form className="login card" onSubmit={submit}>
      <h1>mini-siem</h1>
      <input name="username" placeholder="usuário" autoComplete="username" required />
      <input name="password" type="password" placeholder="senha" autoComplete="current-password" required />
      <button className="primary">Entrar</button>
      {error && <span className="error">{error}</span>}
    </form>
  );
}
