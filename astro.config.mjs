import { defineConfig } from 'astro/config';
import sitemap from '@astrojs/sitemap';

const isNetlify =
  process.env.NETLIFY === 'true' || process.env.DEPLOY_TARGET === 'netlify';

export default defineConfig({
  site:
    process.env.SITE_URL ||
    (isNetlify
      ? 'https://0x013h-sec.netlify.app'
      : 'https://pepbritisnasetiawan.github.io'),
  base: process.env.BASE_PATH || (isNetlify ? '/' : '/porto-BT/'),
  integrations: [sitemap()],
  server: { port: 4321 },
});
