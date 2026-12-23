import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// Dev: proxy /api to FastAPI so the session cookie stays same-origin (SameSite=Strict, Path=/api).
export default defineConfig({
  plugins: [react()],
  server: { port: 5173, strictPort: true, proxy: { "/api": "http://127.0.0.1:8000" } },
  build: { sourcemap: false, target: "es2022" },
});
