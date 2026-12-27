import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import path from "node:path";

// En desarrollo, `/api` se reenvía a la SOC API para evitar CORS.
export default defineConfig({
  plugins: [react()],
  resolve: {
    alias: {
      "@": path.resolve(__dirname, "src"),
      "@tokens": path.resolve(__dirname, "design-tokens.js"),
    },
  },
  server: {
    port: 5173,
    proxy: {
      "/api": {
        target: process.env.VITE_SOC_API_URL || "http://localhost:8001",
        changeOrigin: true,
        rewrite: (p) => p.replace(/^\/api/, ""),
      },
    },
  },
});
