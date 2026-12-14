const API_URL = process.env.API_URL ?? "http://api:8000";

/** @type {import('next').NextConfig} */
export default {
  output: "standalone",
  poweredByHeader: false,
  // O navegador só fala com o painel; /api vai para a API pela rede interna.
  async rewrites() {
    return [{ source: "/api/:path*", destination: `${API_URL}/api/:path*` }];
  },
};
