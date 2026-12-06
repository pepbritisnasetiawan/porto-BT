import { listedCases } from '../data/cases';
import { profile } from '../data/profile';

export async function GET() {
  const site = 'https://pepbritisnasetiawan.github.io/porto-BT/';
  const items = listedCases
    .slice(0, 20)
    .map(
      (c) => `
    <item>
      <title><![CDATA[${c.codename}]]></title>
      <link>${site}cases/${c.id}/</link>
      <guid>${site}cases/${c.id}/</guid>
      <pubDate>${new Date(c.date + '-01').toUTCString()}</pubDate>
      <description><![CDATA[[${c.sourceLabel}] ${c.summary} — ${c.outcomeMetric}]]></description>
      <category>${c.track}</category>
    </item>`,
    )
    .join('\n');

  const xml = `<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0" xmlns:atom="http://www.w3.org/2005/Atom">
  <channel>
    <title>${profile.fullName} (${profile.name}) — DFIR &amp; Security Engineering</title>
    <link>${site}</link>
    <description>Evidence-driven DFIR, detection engineering, and malware RE reports (${listedCases.length} cataloged entries, UTC-normalized).</description>
    <language>en-us</language>
    <atom:link href="${site}rss.xml" rel="self" type="application/rss+xml" />
    ${items}
  </channel>
</rss>`;

  return new Response(xml, {
    headers: { 'Content-Type': 'application/xml; charset=utf-8' },
  });
}
