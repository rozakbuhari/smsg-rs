/**
 * Lightweight zero-dependency remark plugin that transforms ```mermaid fenced
 * code blocks into raw HTML <div class="smsg-mermaid-wrap"><pre class="mermaid">
 * blocks before Expressive Code highlights code fences.
 *
 * Rendering happens client-side via lazy-imported `mermaid` only on pages that
 * actually contain `.mermaid` elements — zero headless browser / Playwright
 * dependency in CI or Cloudflare Pages.
 */

function escapeHtml(value) {
  return value
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;');
}

function transformNode(node) {
  if (!node || typeof node !== 'object') return;
  if (Array.isArray(node.children)) {
    for (let i = 0; i < node.children.length; i += 1) {
      const child = node.children[i];
      if (child && child.type === 'code' && child.lang === 'mermaid') {
        const escaped = escapeHtml(child.value ?? '');
        node.children[i] = {
          type: 'html',
          value: `<div class="smsg-mermaid-wrap" data-mermaid-source="${escaped}"><pre class="mermaid">${escaped}</pre></div>`,
        };
      } else {
        transformNode(child);
      }
    }
  }
}

export default function remarkMermaid() {
  return (tree) => {
    transformNode(tree);
  };
}
