import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// These services send no CORS headers, so the browser reaches them through this origin.
// A production host needs the same rules:
//   /trust-registry/performers/* → https://performers-registry.utopia-world.dev/*
//   /trust-registry/guild/*      → https://registry.cognitive-proof.com/*
//   /status-lists/guild/*        → https://consent.cognitive-proof.com/*
//   /crls/utopia/*               → https://ca.utopia-world.dev/*
const forward = (from: string, target: string) => ({
  [from]: { target, changeOrigin: true, rewrite: (path: string) => path.slice(from.length) },
})
const proxy = {
  ...forward('/trust-registry/performers', 'https://performers-registry.utopia-world.dev'),
  ...forward('/trust-registry/guild', 'https://registry.cognitive-proof.com'),
  ...forward('/status-lists/guild', 'https://consent.cognitive-proof.com'),
  ...forward('/crls/utopia', 'https://ca.utopia-world.dev'),
}

export default defineConfig({
  plugins: [react()],
  // The component packages are linked from their checkouts, which have a React of their own.
  resolve: { dedupe: ['react', 'react-dom', '@xyflow/react'] },
  worker: { format: 'es' },
  server: { port: 5190, strictPort: true, proxy, fs: { allow: ['.', '../c2pa-react-component', '../c2pa-react-cawg-component', '../utopia-delegate/src/zcap', '../utopia-delegate/node_modules/canonicalize'] } },
  preview: { port: 5190, strictPort: true, proxy },
})
