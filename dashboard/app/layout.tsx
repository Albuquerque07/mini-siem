import type { ReactNode } from "react";
import "./globals.css";

export const metadata = { title: "mini-siem" };

// Renderização dinâmica em todas as rotas: o nonce da CSP (ver middleware.ts) é por
// requisição, então o Next precisa renderizar no momento do pedido para aplicá-lo aos
// scripts. Sem isto, uma página estática ficaria sem o nonce e o navegador a bloquearia.
export const dynamic = "force-dynamic";

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="pt-BR">
      <body>{children}</body>
    </html>
  );
}
