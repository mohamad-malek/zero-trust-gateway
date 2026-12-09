import { defineConfig } from 'vite';

const upstream = process.env.DASHBOARD_API_ORIGIN;
let proxy;

if (upstream) {
  const url = new URL(upstream);
  if (
    url.protocol !== 'https:' ||
    url.username || url.password || url.pathname !== '/' || url.search || url.hash
  ) {
    throw new Error('DASHBOARD_API_ORIGIN must be an HTTPS origin with no credentials or path.');
  }
  proxy = { '/api/v1/': { target: url.origin, changeOrigin: true, secure: true } };
}

const headers = { 'Content-Security-Policy': "frame-ancestors 'none'" };

export default defineConfig({
  base: '/dashboard/',
  server: { host: '127.0.0.1', port: 4174, strictPort: true, headers, proxy },
  preview: { host: '127.0.0.1', port: 4175, strictPort: true, headers, proxy },
});
