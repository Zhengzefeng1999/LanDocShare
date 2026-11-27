import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';

export default defineConfig({
  plugins: [react(), tailwindcss()],
  build: {
    outDir: '../LanDocShare.Server/wwwroot',
    emptyOutDir: true,
  },
  server: {
    port: 5173,
    proxy: {
      '/api': 'http://127.0.0.1:8766',
      '/libraries': 'http://127.0.0.1:8767',
      '/register': 'http://127.0.0.1:8767',
      '/mcp': 'http://127.0.0.1:8766',
    },
  },
});
