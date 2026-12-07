import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// During development (npm run dev) API calls go to the FastAPI server on port 8000.
export default defineConfig({
  plugins: [react()],
  server: { port: 5173, proxy: { "/api": "http://127.0.0.1:8000" } },
  build: { outDir: "dist", emptyOutDir: true, chunkSizeWarningLimit: 1200 },
});
