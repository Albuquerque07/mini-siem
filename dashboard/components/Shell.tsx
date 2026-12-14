import type { ReactNode } from "react";
import { api } from "@/lib/api";
import Nav from "./Nav";

export default async function Shell({ children }: { children: ReactNode }) {
  const me = await api<{ user: string }>("/api/me");
  return (
    <>
      <Nav user={me.user} />
      <main>{children}</main>
    </>
  );
}
