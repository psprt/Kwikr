/**
 * Kwikr — E2EE Real-Time Collaborative Vector Whiteboard
 * Supports pen, highlighter, line, rectangle, circle, eraser, paper grids,
 * undo/clear, real-time encrypted KTP/1 sync, and crisp PNG / SVG export.
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
(function (global) {
  'use strict';

  function escAttr(s) {
    return String(s).replace(/&/g, '&amp;').replace(/"/g, '&quot;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  }

  class KwikrWhiteboard {
    constructor(canvas, opts = {}) {
      this.canvas = canvas;
      this.ctx = canvas.getContext('2d');
      this.onEmit = opts.onEmit || (() => {});
      this.onCount = opts.onCount || (() => {});

      this.logicalW = 1000;
      this.logicalH = 600;
      this.tool = 'pen';        // pen | highlighter | line | rect | circle | eraser
      this.color = '#0F172A';
      this.width = 3;
      this.paper = 'grid';      // blank | grid | dot
      this.strokes = [];
      this.activeStroke = null;
      this.drawing = false;

      this._bindEvents();
      this.resize();
      this.render();
    }

    setTool(t) { this.tool = t; }
    setColor(c) { this.color = c; }
    setWidth(w) { this.width = Number(w) || 3; }
    setPaper(p) { this.paper = p; this.render(); }

    resize() {
      const rect = this.canvas.getBoundingClientRect();
      const dpr = Math.min(2, window.devicePixelRatio || 1);
      const cw = Math.max(300, Math.round(rect.width || this.logicalW));
      const ch = Math.max(220, Math.round(rect.height || this.logicalH));
      this.canvas.width = Math.round(cw * dpr);
      this.canvas.height = Math.round(ch * dpr);
      this.ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      this._cssW = cw;
      this._cssH = ch;
      this.render();
    }

    _toNorm(ev) {
      const rect = this.canvas.getBoundingClientRect();
      const x = Math.max(0, Math.min(1, (ev.clientX - rect.left) / (rect.width || 1)));
      const y = Math.max(0, Math.min(1, (ev.clientY - rect.top) / (rect.height || 1)));
      return { x: Number(x.toFixed(4)), y: Number(y.toFixed(4)) };
    }

    _bindEvents() {
      const c = this.canvas;
      c.style.touchAction = 'none';

      c.addEventListener('pointerdown', (ev) => {
        if (ev.button && ev.button !== 0) return;
        c.setPointerCapture(ev.pointerId);
        this.drawing = true;
        const p = this._toNorm(ev);
        this.activeStroke = {
          id: Math.random().toString(36).slice(2, 10),
          tool: this.tool,
          color: this.color,
          width: this.width,
          points: [p]
        };
        this.render();
      });

      c.addEventListener('pointermove', (ev) => {
        if (!this.drawing || !this.activeStroke) return;
        const p = this._toNorm(ev);
        const s = this.activeStroke;
        if (s.tool === 'line' || s.tool === 'rect' || s.tool === 'circle') {
          if (s.points.length === 1) s.points.push(p);
          else s.points[1] = p;
        } else {
          const prev = s.points[s.points.length - 1];
          if (Math.hypot(p.x - prev.x, p.y - prev.y) >= 0.002) s.points.push(p);
        }
        this.render();
      });

      const finish = () => {
        if (!this.drawing || !this.activeStroke) return;
        this.drawing = false;
        const s = this.activeStroke;
        this.activeStroke = null;
        if (s.points.length >= 1) {
          this.strokes.push(s);
          this.onCount(this.strokes.length);
          this.onEmit({ op: 'stroke', stroke: s });
        }
        this.render();
      };
      c.addEventListener('pointerup', finish);
      c.addEventListener('pointercancel', finish);
    }

    addRemoteStroke(stroke, broadcast = false) {
      if (!stroke || !Array.isArray(stroke.points) || !stroke.points.length) return;
      this.strokes.push(stroke);
      this.onCount(this.strokes.length);
      this.render();
      if (broadcast) this.onEmit({ op: 'stroke', stroke });
    }

    applyRemoteEvent(evt) {
      if (!evt || typeof evt !== 'object') return;
      if (evt.op === 'stroke' && evt.stroke) {
        this.addRemoteStroke(evt.stroke, false);
      } else if (evt.op === 'undo') {
        if (evt.id) this.strokes = this.strokes.filter((s) => s.id !== evt.id);
        else this.strokes.pop();
        this.onCount(this.strokes.length);
        this.render();
      } else if (evt.op === 'clear') {
        this.strokes = [];
        this.onCount(0);
        this.render();
      } else if (evt.op === 'paper' && evt.paper) {
        this.setPaper(evt.paper);
      }
    }

    undo() {
      const removed = this.strokes.pop();
      if (!removed) return;
      this.onCount(this.strokes.length);
      this.onEmit({ op: 'undo', id: removed.id });
      this.render();
    }

    clear() {
      this.strokes = [];
      this.onCount(0);
      this.onEmit({ op: 'clear' });
      this.render();
    }

    _drawPaper(ctx, w, h) {
      ctx.fillStyle = '#FFFFFF';
      ctx.fillRect(0, 0, w, h);
      const step = 28;
      if (this.paper === 'grid') {
        ctx.strokeStyle = 'rgba(15, 23, 42, 0.08)';
        ctx.lineWidth = 1;
        ctx.beginPath();
        for (let x = step; x < w; x += step) { ctx.moveTo(x, 0); ctx.lineTo(x, h); }
        for (let y = step; y < h; y += step) { ctx.moveTo(0, y); ctx.lineTo(w, y); }
        ctx.stroke();
      } else if (this.paper === 'dot') {
        ctx.fillStyle = 'rgba(15, 23, 42, 0.16)';
        for (let x = step; x < w; x += step) {
          for (let y = step; y < h; y += step) {
            ctx.beginPath();
            ctx.arc(x, y, 1.3, 0, Math.PI * 2);
            ctx.fill();
          }
        }
      }
    }

    _drawStroke(ctx, s, w, h) {
      const pts = s.points;
      if (!pts || !pts.length) return;
      ctx.save();
      ctx.lineCap = 'round';
      ctx.lineJoin = 'round';
      if (s.tool === 'eraser') {
        ctx.strokeStyle = '#FFFFFF';
        ctx.lineWidth = Math.max(12, s.width * 4.5);
      } else if (s.tool === 'highlighter') {
        ctx.strokeStyle = s.color;
        ctx.globalAlpha = 0.32;
        ctx.lineWidth = Math.max(10, s.width * 4);
      } else {
        ctx.strokeStyle = s.color;
        ctx.lineWidth = s.width;
      }

      if (s.tool === 'line' && pts.length >= 2) {
        ctx.beginPath();
        ctx.moveTo(pts[0].x * w, pts[0].y * h);
        ctx.lineTo(pts[1].x * w, pts[1].y * h);
        ctx.stroke();
      } else if (s.tool === 'rect' && pts.length >= 2) {
        const x = pts[0].x * w, y = pts[0].y * h;
        ctx.strokeRect(x, y, (pts[1].x - pts[0].x) * w, (pts[1].y - pts[0].y) * h);
      } else if (s.tool === 'circle' && pts.length >= 2) {
        const cx = ((pts[0].x + pts[1].x) / 2) * w;
        const cy = ((pts[0].y + pts[1].y) / 2) * h;
        const rx = Math.abs(pts[1].x - pts[0].x) * w / 2;
        const ry = Math.abs(pts[1].y - pts[0].y) * h / 2;
        ctx.beginPath();
        ctx.ellipse(cx, cy, Math.max(1, rx), Math.max(1, ry), 0, 0, Math.PI * 2);
        ctx.stroke();
      } else if (pts.length === 1) {
        ctx.fillStyle = s.tool === 'eraser' ? '#FFFFFF' : s.color;
        ctx.beginPath();
        ctx.arc(pts[0].x * w, pts[0].y * h, Math.max(1, s.width / 2), 0, Math.PI * 2);
        ctx.fill();
      } else {
        ctx.beginPath();
        ctx.moveTo(pts[0].x * w, pts[0].y * h);
        for (let i = 1; i < pts.length; i++) {
          ctx.lineTo(pts[i].x * w, pts[i].y * h);
        }
        ctx.stroke();
      }
      ctx.restore();
    }

    render() {
      const w = this._cssW || this.logicalW;
      const h = this._cssH || this.logicalH;
      this._drawPaper(this.ctx, w, h);
      for (const s of this.strokes) this._drawStroke(this.ctx, s, w, h);
      if (this.activeStroke) this._drawStroke(this.ctx, this.activeStroke, w, h);
    }

    exportPng() {
      return this.canvas.toDataURL('image/png');
    }

    exportSvg() {
      const w = this.logicalW;
      const h = this.logicalH;
      const parts = [`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${w} ${h}" width="${w}" height="${h}">`];
      parts.push(`<rect width="${w}" height="${h}" fill="#FFFFFF"/>`);
      if (this.paper === 'grid') {
        const lines = [];
        for (let x = 28; x < w; x += 28) lines.push(`M${x} 0V${h}`);
        for (let y = 28; y < h; y += 28) lines.push(`M0 ${y}H${w}`);
        parts.push(`<path d="${lines.join('')}" stroke="rgba(15,23,42,0.08)" stroke-width="1" fill="none"/>`);
      } else if (this.paper === 'dot') {
        for (let x = 28; x < w; x += 28) {
          for (let y = 28; y < h; y += 28) {
            parts.push(`<circle cx="${x}" cy="${y}" r="1.3" fill="rgba(15,23,42,0.16)"/>`);
          }
        }
      }
      for (const s of this.strokes) {
        const pts = s.points;
        if (!pts || !pts.length) continue;
        const stroke = s.tool === 'eraser' ? '#FFFFFF' : escAttr(s.color);
        const sw = s.tool === 'eraser' ? Math.max(12, s.width * 4.5) : (s.tool === 'highlighter' ? Math.max(10, s.width * 4) : s.width);
        const op = s.tool === 'highlighter' ? ' stroke-opacity="0.32"' : '';
        if (s.tool === 'line' && pts.length >= 2) {
          parts.push(`<line x1="${(pts[0].x * w).toFixed(1)}" y1="${(pts[0].y * h).toFixed(1)}" x2="${(pts[1].x * w).toFixed(1)}" y2="${(pts[1].y * h).toFixed(1)}" stroke="${stroke}" stroke-width="${sw}" stroke-linecap="round"${op}/>`);
        } else if (s.tool === 'rect' && pts.length >= 2) {
          const x = Math.min(pts[0].x, pts[1].x) * w;
          const y = Math.min(pts[0].y, pts[1].y) * h;
          const rw = Math.abs(pts[1].x - pts[0].x) * w;
          const rh = Math.abs(pts[1].y - pts[0].y) * h;
          parts.push(`<rect x="${x.toFixed(1)}" y="${y.toFixed(1)}" width="${rw.toFixed(1)}" height="${rh.toFixed(1)}" fill="none" stroke="${stroke}" stroke-width="${sw}" stroke-linejoin="round"${op}/>`);
        } else if (s.tool === 'circle' && pts.length >= 2) {
          const cx = ((pts[0].x + pts[1].x) / 2) * w;
          const cy = ((pts[0].y + pts[1].y) / 2) * h;
          const rx = Math.abs(pts[1].x - pts[0].x) * w / 2;
          const ry = Math.abs(pts[1].y - pts[0].y) * h / 2;
          parts.push(`<ellipse cx="${cx.toFixed(1)}" cy="${cy.toFixed(1)}" rx="${rx.toFixed(1)}" ry="${ry.toFixed(1)}" fill="none" stroke="${stroke}" stroke-width="${sw}"${op}/>`);
        } else {
          const d = pts.map((p, i) => `${i === 0 ? 'M' : 'L'}${(p.x * w).toFixed(1)} ${(p.y * h).toFixed(1)}`).join(' ');
          parts.push(`<path d="${d}" fill="none" stroke="${stroke}" stroke-width="${sw}" stroke-linecap="round" stroke-linejoin="round"${op}/>`);
        }
      }
      parts.push('</svg>');
      return parts.join('');
    }
  }

  global.KwikrWhiteboard = KwikrWhiteboard;
})(typeof window !== 'undefined' ? window : globalThis);
