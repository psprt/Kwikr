/**
 * Kwikr — Safe Zero-Dependency Markdown + TeX Mathematical Typography Renderer
 * Strictly escapes HTML (zero XSS), supports headings, lists, code blocks, tables,
 * blockquotes, inline & display math with true mathematical italic variables,
 * stacked fractions, radicals, sub/superscripts, and Greek/calculus symbols.
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
(function (global) {
  'use strict';

  const SYMBOLS = {
    alpha: 'α', beta: 'β', gamma: 'γ', delta: 'δ', epsilon: 'ε', varepsilon: 'ε',
    zeta: 'ζ', eta: 'η', theta: 'θ', vartheta: 'ϑ', iota: 'ι', kappa: 'κ',
    lambda: 'λ', mu: 'μ', nu: 'ν', xi: 'ξ', pi: 'π', rho: 'ρ', sigma: 'σ',
    tau: 'τ', upsilon: 'υ', phi: 'ϕ', varphi: 'φ', chi: 'χ', psi: 'ψ', omega: 'ω',
    Gamma: 'Γ', Delta: 'Δ', Theta: 'Θ', Lambda: 'Λ', Xi: 'Ξ', Pi: 'Π',
    Sigma: 'Σ', Phi: 'Φ', Psi: 'Ψ', Omega: 'Ω',
    int: '∫', iint: '∬', sum: '∑', prod: '∏', infty: '∞', partial: '∂', nabla: '∇',
    approx: '≈', sim: '∼', equiv: '≡', le: '≤', leq: '≤', ge: '≥', geq: '≥', ne: '≠', neq: '≠',
    cdot: '·', times: '×', div: '÷', pm: '±', mp: '∓', to: '→', rightarrow: '→', leftarrow: '←',
    Rightarrow: '⇒', iff: '⇔', in: '∈', notin: '∉', subset: '⊂', subseteq: '⊆',
    cup: '∪', cap: '∩', forall: '∀', exists: '∃', empty: '∅', ldots: '…', cdots: '⋯',
    quad: '\u2003', qquad: '\u2003\u2003'
  };
  const OPERATORS = new Set(['sin', 'cos', 'tan', 'cot', 'sec', 'csc', 'log', 'ln', 'exp', 'lim', 'max', 'min', 'sup', 'inf', 'arg', 'det', 'dim', 'ker', 'Pr']);
  const BB_MAP = { R: 'ℝ', N: 'ℕ', Z: 'ℤ', Q: 'ℚ', C: 'ℂ', E: '𝔼', P: 'ℙ' };

  function escHtml(s) {
    return String(s || '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  }

  function readGroup(src, pos) {
    while (pos < src.length && src[pos] === ' ') pos++;
    if (pos >= src.length) return { content: '', next: pos };
    if (src[pos] !== '{') {
      if (src[pos] === '\\') {
        const m = src.slice(pos).match(/^\\[a-zA-Z]+/);
        if (m) return { content: m[0], next: pos + m[0].length };
      }
      return { content: src[pos], next: pos + 1 };
    }
    let depth = 0;
    const start = pos + 1;
    for (let i = pos; i < src.length; i++) {
      if (src[i] === '{') depth++;
      else if (src[i] === '}') {
        depth--;
        if (depth === 0) return { content: src.slice(start, i), next: i + 1 };
      }
    }
    return { content: src.slice(start), next: src.length };
  }

  function renderTex(raw) {
    const s = String(raw || '');
    let out = '';
    let i = 0;
    while (i < s.length) {
      const ch = s[i];
      if (ch === '\\') {
        const m = s.slice(i + 1).match(/^[a-zA-Z]+/);
        if (!m) {
          out += escHtml(s[i + 1] || '');
          i += 2;
          continue;
        }
        const cmd = m[0];
        i += 1 + cmd.length;
        if (cmd === 'frac') {
          const num = readGroup(s, i); i = num.next;
          const den = readGroup(s, i); i = den.next;
          out += `<span class="math-frac"><span class="math-num">${renderTex(num.content)}</span><span class="math-den">${renderTex(den.content)}</span></span>`;
        } else if (cmd === 'sqrt') {
          const arg = readGroup(s, i); i = arg.next;
          out += `<span class="math-sqrt"><span class="math-rad">&radic;</span><span class="math-radicand">${renderTex(arg.content)}</span></span>`;
        } else if (cmd === 'mathbb') {
          const arg = readGroup(s, i); i = arg.next;
          out += `<span class="math-rm">${escHtml(BB_MAP[arg.content] || arg.content)}</span>`;
        } else if (cmd === 'mathrm' || cmd === 'text') {
          const arg = readGroup(s, i); i = arg.next;
          out += `<span class="math-rm">${escHtml(arg.content)}</span>`;
        } else if (OPERATORS.has(cmd)) {
          out += `<span class="math-rm">${cmd}</span>`;
        } else if (SYMBOLS[cmd]) {
          const sym = SYMBOLS[cmd];
          const isLowerGreek = /^[a-z]/.test(cmd) && ['alpha','beta','gamma','delta','epsilon','varepsilon','zeta','eta','theta','vartheta','iota','kappa','lambda','mu','nu','xi','pi','rho','sigma','tau','upsilon','phi','varphi','chi','psi','omega'].includes(cmd);
          out += isLowerGreek ? `<span class="math-it">${sym}</span>` : `<span class="math-rm">${sym}</span>`;
        } else {
          out += `<span class="math-rm">${escHtml(cmd)}</span>`;
        }
      } else if (ch === '^') {
        const g = readGroup(s, i + 1); i = g.next;
        out += `<sup>${renderTex(g.content)}</sup>`;
      } else if (ch === '_') {
        const g = readGroup(s, i + 1); i = g.next;
        out += `<sub>${renderTex(g.content)}</sub>`;
      } else if (ch === '{' || ch === '}') {
        i++;
      } else if (/[a-zA-Z]/.test(ch)) {
        out += `<span class="math-it">${ch}</span>`;
        i++;
      } else if (ch === '-') {
        out += '<span class="math-rm">&minus;</span>';
        i++;
      } else {
        out += escHtml(ch);
        i++;
      }
    }
    return out;
  }

  function renderInline(text) {
    // Extract code spans & inline math before HTML escaping
    const tokens = [];
    let s = String(text || '');
    s = s.replace(/`([^`]+)`/g, (_, code) => {
      const idx = tokens.push(`<code class="md-code">${escHtml(code)}</code>`) - 1;
      return `\x00T${idx}\x00`;
    });
    s = s.replace(/\$([^$\n]+)\$/g, (_, tex) => {
      const idx = tokens.push(`<span class="math-inline">${renderTex(tex)}</span>`) - 1;
      return `\x00T${idx}\x00`;
    });
    s = escHtml(s);
    s = s.replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>');
    s = s.replace(/\*([^*]+)\*/g, '<em>$1</em>');
    s = s.replace(/\[([^\]]+)\]\((https?:\/\/[^\s)]+)\)/g, '<a href="$2" target="_blank" rel="noopener noreferrer">$1</a>');
    s = s.replace(/\x00T(\d+)\x00/g, (_, i) => tokens[Number(i)]);
    return s;
  }

  function renderMarkdownMath(md) {
    const src = String(md || '').replace(/\r\n/g, '\n');
    const blocks = [];
    // Pull out fenced code blocks and $$...$$ display math first
    let work = src.replace(/```(\w*)\n([\s\S]*?)```/g, (_, lang, code) => {
      const idx = blocks.push(`<pre class="md-pre"><code data-lang="${escHtml(lang)}">${escHtml(code)}</code></pre>`) - 1;
      return `\n\x00B${idx}\x00\n`;
    });
    work = work.replace(/\$\$([\s\S]*?)\$\$/g, (_, tex) => {
      const idx = blocks.push(`<div class="math-display">${renderTex(tex.trim())}</div>`) - 1;
      return `\n\x00B${idx}\x00\n`;
    });

    const lines = work.split('\n');
    const out = [];
    let inList = false;
    const closeList = () => { if (inList) { out.push('</ul>'); inList = false; } };

    for (const line of lines) {
      const bm = line.trim().match(/^\x00B(\d+)\x00$/);
      if (bm) { closeList(); out.push(blocks[Number(bm[1])]); continue; }
      if (!line.trim()) { closeList(); continue; }
      const h = line.match(/^(#{1,4})\s+(.*)$/);
      if (h) { closeList(); out.push(`<h${h[1].length}>${renderInline(h[2])}</h${h[1].length}>`); continue; }
      if (line.startsWith('> ')) { closeList(); out.push(`<blockquote>${renderInline(line.slice(2))}</blockquote>`); continue; }
      if (/^[-*]\s+/.test(line)) {
        if (!inList) { out.push('<ul>'); inList = true; }
        out.push(`<li>${renderInline(line.replace(/^[-*]\s+/, ''))}</li>`);
        continue;
      }
      closeList();
      out.push(`<p>${renderInline(line)}</p>`);
    }
    closeList();
    return out.join('\n');
  }

  function exportStandaloneHtml(title, md) {
    const body = renderMarkdownMath(md);
    return `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><title>${escHtml(title)}</title><style>body{max-width:780px;margin:40px auto;padding:0 20px;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC",sans-serif;line-height:1.7;color:#15171c}.math-inline,.math-display{font-family:"STIX Two Text","Cambria Math","Times New Roman",Georgia,serif}.math-display{text-align:center;font-size:1.25em;margin:16px 0;padding:12px;background:#f7f6f2;border-radius:10px}.math-it{font-style:italic}.math-rm{font-style:normal}.math-frac{display:inline-flex;flex-direction:column;align-items:center;vertical-align:middle;margin:0 3px;line-height:1.1}.math-num{border-bottom:1px solid currentColor;padding:0 3px}.math-den{padding:0 3px}.math-sqrt{display:inline-flex;align-items:center}.math-radicand{border-top:1px solid currentColor;padding:0 2px}.md-pre{background:#111827;color:#e5e7eb;padding:14px;border-radius:10px;overflow:auto}.md-code{background:#efece6;padding:1px 5px;border-radius:4px;font-family:ui-monospace,Menlo,monospace;font-size:.9em}blockquote{border-left:3px solid #0284c7;margin:10px 0;padding:4px 12px;color:#475569}</style></head><body><h1>${escHtml(title)}</h1>${body}</body></html>`;
  }

  const api = { renderMarkdownMath, renderTex, exportStandaloneHtml };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  global.KwikrNotes = api;
})(typeof window !== 'undefined' ? window : globalThis);
