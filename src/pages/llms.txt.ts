import type { APIRoute } from 'astro';
import { profile } from '../data/profile';

export const GET: APIRoute = ({ site }) => {
  const root = new URL(import.meta.env.BASE_URL, site ?? 'https://0x013h-sec.netlify.app').toString();
  const body = `# ${profile.fullName} (${profile.name})

> ${profile.roleLine}
> Evidence-driven threat research, incident triage, malware reverse engineering, detection engineering, and spoiler-free blue-team methodology notes. Built with Astro, zero trackers.

- Canonical: ${root}
- Case Archive: ${root}cases/
- Detections & Hunting: ${root}detections/
- RSS Feed: ${root}rss.xml
- Contact: ${profile.email}
- Source Repository: https://github.com/pepbritisnasetiawan/porto-BT
- LinkedIn: https://www.linkedin.com/in/pepbri-tisna-setiawan/
`;
  return new Response(body, {
    headers: { 'Content-Type': 'text/plain; charset=utf-8' },
  });
};
