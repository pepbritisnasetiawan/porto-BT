/**
 * Utility to render markdown writeups to HTML cleanly.
 */
export function renderWriteup(md: string): string {
  // Preserve fenced code blocks
  const codeBlocks: string[] = [];
  let text = md.replace(/```([a-z0-9_-]*)\n([\s\S]*?)```/gi, (_, lang, code) => {
    const placeholder = `__CODE_BLOCK_${codeBlocks.length}__`;
    const escapedCode = code
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;');
    codeBlocks.push(`<pre class="ioc-block" data-lang="${lang || ''}"><code>${escapedCode}</code></pre>`);
    return placeholder;
  });

  // Escape HTML entities
  text = text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');

  // Inline formatting
  text = text.replace(/`([^`]+)`/g, '<code>$1</code>');
  text = text.replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>');
  text = text.replace(/\[([^\]]+)\]\(([^)]+)\)/g, '<a href="$2" target="_blank" rel="noopener">$1</a>');

  // Headings
  text = text.replace(/^#### (.+)$/gm, '<h4>$1</h4>');
  text = text.replace(/^### (.+)$/gm, '<h3>$1</h3>');
  text = text.replace(/^## (.+)$/gm, '<h2>$1</h2>');
  text = text.replace(/^# (.+)$/gm, '<h2>$1</h2>');

  // Lists and dividers
  text = text.replace(/^\s*[-*] (.+)$/gm, '<li>$1</li>');
  text = text.replace(/^---+$/gm, '<hr style="border:none; border-top:1px dashed var(--rule-soft); margin:20px 0;"/>');

  // Wrap lines / paragraphs and tables
  text = text
    .split(/\n{2,}/)
    .map((block) => {
      const t = block.trim();
      if (!t) return '';
      if (t.startsWith('__CODE_BLOCK_')) return t;
      if (t.startsWith('<h') || t.startsWith('<li') || t.startsWith('<ul') || t.startsWith('<table') || t.startsWith('<hr')) return t;
      if (t.includes('<li>')) return `<ul>${t}</ul>`;
      
      // Simple table support
      if (t.includes('|') && t.split('\n').some((l) => l.trim().startsWith('|'))) {
        const rows = t.split('\n').filter((l) => l.trim().startsWith('|') && !l.includes('---'));
        if (rows.length > 0) {
          const tableHtml = rows.map((r, idx) => {
            const cells = r.split('|').map((c) => c.trim()).filter((c) => c.length > 0);
            const tag = idx === 0 ? 'th' : 'td';
            return `<tr>${cells.map((c) => `<${tag}>${c}</${tag}>`).join('')}</tr>`;
          }).join('');
          return `<div class="table-wrap" style="margin-block:14px"><table class="report-table"><tbody>${tableHtml}</tbody></table></div>`;
        }
      }
      return `<p>${t.replace(/\n/g, '<br/>')}</p>`;
    })
    .join('\n');

  // Restore code blocks
  codeBlocks.forEach((block, idx) => {
    text = text.replace(`__CODE_BLOCK_${idx}__`, block);
  });

  return text;
}
