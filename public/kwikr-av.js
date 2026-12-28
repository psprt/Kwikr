/**
 * Kwikr — Zero-Dependency Local A/V DSP & Effects Engine (KwikrAv)
 *  - Audio Denoise: Web Audio highpass/lowpass + compressor + adaptive soft noise gate
 *  - Video Denoise: Motion-adaptive temporal IIR grain reduction
 *  - Virtual Background: Blur / Studio / Warm / Midnight with instant portrait matte
 *    or YCbCr calibrated empty-room cutout (100% offline, zero ML downloads)
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
(function (global) {
  'use strict';

  function clampByte(v) {
    return v < 0 ? 0 : (v > 255 ? 255 : v);
  }

  function rgbToYCbCr(r, g, b) {
    const y = 0.299 * r + 0.587 * g + 0.114 * b;
    const cb = 128 - 0.168736 * r - 0.331264 * g + 0.5 * b;
    const cr = 128 + 0.5 * r - 0.418688 * g - 0.081312 * b;
    return [y, cb, cr];
  }

  function createAudioProcessor(rawStream, opts) {
    const cfg = Object.assign({ enabled: true }, opts || {});
    const audioTrack = rawStream && rawStream.getAudioTracks ? rawStream.getAudioTracks()[0] : null;
    const AC = global.AudioContext || global.webkitAudioContext;
    if (!audioTrack || !AC) {
      return {
        stream: rawStream,
        track: audioTrack,
        setEnabled: () => {},
        isEnabled: () => false,
        destroy: () => {}
      };
    }

    let enabled = !!cfg.enabled;
    let ctx = null;
    let dest = null;
    let src = null;
    let highpass = null;
    let lowpass = null;
    let comp = null;
    let analyser = null;
    let gateGain = null;
    let fxGain = null;
    let bypassGain = null;
    let gateTimer = 0;
    let destroyed = false;

    try {
      ctx = new AC();
      if (ctx.state === 'suspended') ctx.resume().catch(() => {});
      src = ctx.createMediaStreamSource(new MediaStream([audioTrack]));
      dest = ctx.createMediaStreamDestination();

      // FX path: HPF -> LPF -> Compressor -> Analyser -> Adaptive Gate -> fxGain -> dest
      highpass = ctx.createBiquadFilter();
      highpass.type = 'highpass';
      highpass.frequency.value = 95;
      highpass.Q.value = 0.7;

      lowpass = ctx.createBiquadFilter();
      lowpass.type = 'lowpass';
      lowpass.frequency.value = 7200;
      lowpass.Q.value = 0.7;

      comp = ctx.createDynamicsCompressor();
      comp.threshold.value = -24;
      comp.knee.value = 18;
      comp.ratio.value = 4;
      comp.attack.value = 0.005;
      comp.release.value = 0.15;

      analyser = ctx.createAnalyser();
      analyser.fftSize = 512;

      gateGain = ctx.createGain();
      gateGain.gain.value = 1.0;

      fxGain = ctx.createGain();
      fxGain.gain.value = enabled ? 1.0 : 0.0;

      bypassGain = ctx.createGain();
      bypassGain.gain.value = enabled ? 0.0 : 1.0;

      src.connect(highpass);
      highpass.connect(lowpass);
      lowpass.connect(comp);
      comp.connect(analyser);
      analyser.connect(gateGain);
      gateGain.connect(fxGain);
      fxGain.connect(dest);

      // Direct bypass path
      src.connect(bypassGain);
      bypassGain.connect(dest);

      const tdBuf = new Float32Array(analyser.fftSize);
      let noiseFloor = 0.008;
      gateTimer = setInterval(() => {
        if (destroyed || !enabled || !ctx || ctx.state === 'closed') return;
        analyser.getFloatTimeDomainData(tdBuf);
        let sum = 0;
        for (let i = 0; i < tdBuf.length; i++) sum += tdBuf[i] * tdBuf[i];
        const rms = Math.sqrt(sum / tdBuf.length);
        // Adapt noise floor quickly downward, slowly upward
        if (rms < noiseFloor) {
          noiseFloor = noiseFloor * 0.85 + rms * 0.15;
        } else if (rms < noiseFloor * 1.9) {
          noiseFloor = noiseFloor * 0.992 + rms * 0.008;
        }
        const thresh = Math.max(0.014, noiseFloor * 2.2);
        const now = ctx.currentTime;
        if (rms >= thresh) {
          gateGain.gain.setTargetAtTime(1.0, now, 0.015);
        } else {
          gateGain.gain.setTargetAtTime(0.14, now, 0.06);
        }
      }, 35);
    } catch (_) {
      return {
        stream: rawStream,
        track: audioTrack,
        setEnabled: () => {},
        isEnabled: () => false,
        destroy: () => {}
      };
    }

    const outStream = dest.stream;
    const outTrack = outStream.getAudioTracks()[0] || audioTrack;

    return {
      stream: outStream,
      track: outTrack,
      setEnabled(next) {
        enabled = !!next;
        if (destroyed || !ctx || ctx.state === 'closed') return;
        try {
          if (ctx.state === 'suspended') ctx.resume().catch(() => {});
          const now = ctx.currentTime;
          fxGain.gain.setTargetAtTime(enabled ? 1.0 : 0.0, now, 0.02);
          bypassGain.gain.setTargetAtTime(enabled ? 0.0 : 1.0, now, 0.02);
          if (!enabled) gateGain.gain.setTargetAtTime(1.0, now, 0.01);
        } catch (_) {}
      },
      isEnabled: () => enabled,
      destroy() {
        if (destroyed) return;
        destroyed = true;
        clearInterval(gateTimer);
        try { src.disconnect(); } catch (_) {}
        try { fxGain.disconnect(); } catch (_) {}
        try { bypassGain.disconnect(); } catch (_) {}
        try { ctx.close(); } catch (_) {}
      }
    };
  }

  function paintStaticBackdrop(ctx, w, h, mode) {
    if (mode === 'studio') {
      const g = ctx.createLinearGradient(0, 0, w, h);
      g.addColorStop(0, '#E6EEF8');
      g.addColorStop(0.55, '#CBD8EA');
      g.addColorStop(1, '#9EB5D1');
      ctx.fillStyle = g;
      ctx.fillRect(0, 0, w, h);
      // Soft architectural bokeh
      const drawOrb = (cx, cy, rad, col) => {
        const rg = ctx.createRadialGradient(cx, cy, 4, cx, cy, rad);
        rg.addColorStop(0, col);
        rg.addColorStop(1, 'rgba(255,255,255,0)');
        ctx.fillStyle = rg;
        ctx.beginPath();
        ctx.arc(cx, cy, rad, 0, Math.PI * 2);
        ctx.fill();
      };
      drawOrb(w * 0.2, h * 0.22, w * 0.28, 'rgba(255,255,255,0.65)');
      drawOrb(w * 0.82, h * 0.3, w * 0.24, 'rgba(186,230,253,0.55)');
      drawOrb(w * 0.55, h * 0.88, w * 0.35, 'rgba(148,163,184,0.35)');
      return;
    }
    if (mode === 'warm') {
      const g = ctx.createLinearGradient(0, 0, w, h);
      g.addColorStop(0, '#FEF3C7');
      g.addColorStop(0.5, '#FDE68A');
      g.addColorStop(1, '#D6B98C');
      ctx.fillStyle = g;
      ctx.fillRect(0, 0, w, h);
      const rg = ctx.createRadialGradient(w * 0.78, h * 0.2, 8, w * 0.78, h * 0.2, w * 0.42);
      rg.addColorStop(0, 'rgba(255,251,235,0.8)');
      rg.addColorStop(1, 'rgba(255,251,235,0)');
      ctx.fillStyle = rg;
      ctx.fillRect(0, 0, w, h);
      return;
    }
    // midnight
    const g = ctx.createLinearGradient(0, 0, w, h);
    g.addColorStop(0, '#0F172A');
    g.addColorStop(0.55, '#1E293B');
    g.addColorStop(1, '#0C4A6E');
    ctx.fillStyle = g;
    ctx.fillRect(0, 0, w, h);
    const rg = ctx.createRadialGradient(w * 0.22, h * 0.28, 6, w * 0.22, h * 0.28, w * 0.36);
    rg.addColorStop(0, 'rgba(56,189,248,0.28)');
    rg.addColorStop(1, 'rgba(56,189,248,0)');
    ctx.fillStyle = rg;
    ctx.fillRect(0, 0, w, h);
    const rg2 = ctx.createRadialGradient(w * 0.82, h * 0.75, 6, w * 0.82, h * 0.75, w * 0.32);
    rg2.addColorStop(0, 'rgba(129,140,248,0.24)');
    rg2.addColorStop(1, 'rgba(129,140,248,0)');
    ctx.fillStyle = rg2;
    ctx.fillRect(0, 0, w, h);
  }

  function createVideoProcessor(rawStream, opts) {
    const state = Object.assign({ denoise: false, bgMode: 'none' }, opts || {});
    const rawTrack = rawStream && rawStream.getVideoTracks ? rawStream.getVideoTracks()[0] : null;
    if (!rawTrack || typeof document === 'undefined') {
      return {
        stream: rawStream,
        track: rawTrack,
        setOptions: () => {},
        getOptions: () => ({ ...state }),
        calibrateBackground: () => false,
        clearBackground: () => {},
        hasCalibration: () => false,
        destroy: () => {}
      };
    }

    const video = document.createElement('video');
    video.muted = true;
    video.playsInline = true;
    video.autoplay = true;
    video.srcObject = new MediaStream([rawTrack]);
    video.play().catch(() => {});

    const canvas = document.createElement('canvas');
    canvas.width = 640;
    canvas.height = 360;
    const ctx = canvas.getContext('2d', { willReadFrequently: true, alpha: false });

    const bgCanvas = document.createElement('canvas');
    bgCanvas.width = 640;
    bgCanvas.height = 360;
    const bgCtx = bgCanvas.getContext('2d', { willReadFrequently: true, alpha: false });

    const blurSmall = document.createElement('canvas');
    blurSmall.width = 64;
    blurSmall.height = 36;
    const blurSmallCtx = blurSmall.getContext('2d', { alpha: false });

    let prevPixels = null;
    let bgRefPixels = null;
    let bgRefW = 0;
    let bgRefH = 0;
    let cachedBgMode = '';
    let cachedBgW = 0;
    let cachedBgH = 0;
    let alphaBuf = null;
    let tmpAlphaBuf = null;
    let lastFramePixels = null;
    let destroyed = false;
    let timer = 0;

    const ensureSize = (w, h) => {
      if (canvas.width !== w || canvas.height !== h) {
        canvas.width = w;
        canvas.height = h;
        bgCanvas.width = w;
        bgCanvas.height = h;
        prevPixels = null;
        alphaBuf = null;
        tmpAlphaBuf = null;
        cachedBgW = 0;
        cachedBgH = 0;
      }
    };

    const ensureStaticBg = (w, h) => {
      if (state.bgMode === 'none' || state.bgMode === 'blur') return;
      if (cachedBgMode === state.bgMode && cachedBgW === w && cachedBgH === h) return;
      paintStaticBackdrop(bgCtx, w, h, state.bgMode);
      cachedBgMode = state.bgMode;
      cachedBgW = w;
      cachedBgH = h;
    };

    const supportsFilter = (() => {
      try {
        bgCtx.filter = 'blur(8px)';
        const ok = bgCtx.filter === 'blur(8px)';
        bgCtx.filter = 'none';
        return ok;
      } catch (_) {
        return false;
      }
    })();

    const computePortraitAlpha = (data, w, h) => {
      const len = w * h;
      if (!alphaBuf || alphaBuf.length !== len) {
        alphaBuf = new Float32Array(len);
        tmpAlphaBuf = new Float32Array(len);
      }
      const cx = w * 0.5;
      const headCy = h * 0.36;
      const headRx = w * 0.20;
      const headRy = h * 0.26;
      const bodyCy = h * 0.88;
      const bodyRx = w * 0.36;
      const bodyRy = h * 0.44;
      for (let y = 0; y < h; y++) {
        const dyH = (y - headCy) / headRy;
        const dyB = (y - bodyCy) / bodyRy;
        const row = y * w;
        for (let x = 0; x < w; x++) {
          const dx = x - cx;
          const dHead = (dx * dx) / (headRx * headRx) + dyH * dyH;
          const dBody = (dx * dx) / (bodyRx * bodyRx) + dyB * dyB;
          const d = Math.min(dHead, dBody);
          let a;
          if (d <= 0.72) a = 1.0;
          else if (d >= 1.42) a = 0.0;
          else {
            const t = (1.42 - d) / 0.70;
            a = t * t * (3 - 2 * t);
          }
          // Light skin-tone boost near torso/head edge
          if (a > 0.05 && a < 0.95) {
            const i = (row + x) * 4;
            const r = data[i], g = data[i + 1], b = data[i + 2];
            const cb = 128 - 0.168736 * r - 0.331264 * g + 0.5 * b;
            const cr = 128 + 0.5 * r - 0.418688 * g - 0.081312 * b;
            if (cb >= 77 && cb <= 127 && cr >= 133 && cr <= 173) {
              a = Math.min(1, a + 0.32);
            }
          }
          alphaBuf[row + x] = a;
        }
      }
      return alphaBuf;
    };

    const computeCalibratedAlpha = (data, ref, w, h) => {
      const len = w * h;
      if (!alphaBuf || alphaBuf.length !== len) {
        alphaBuf = new Float32Array(len);
        tmpAlphaBuf = new Float32Array(len);
      }
      for (let p = 0; p < len; p++) {
        const i = p * 4;
        const r = data[i], g = data[i + 1], b = data[i + 2];
        const rr = ref[i], rg = ref[i + 1], rb = ref[i + 2];
        const dy = (0.299 * (r - rr) + 0.587 * (g - rg) + 0.114 * (b - rb)) * 0.55;
        const dcb = (-0.168736 * (r - rr) - 0.331264 * (g - rg) + 0.5 * (b - rb)) * 1.25;
        const dcr = (0.5 * (r - rr) - 0.418688 * (g - rg) - 0.081312 * (b - rb)) * 1.25;
        const dist = Math.sqrt(dy * dy + dcb * dcb + dcr * dcr);
        let a;
        if (dist <= 20) a = 0.0;
        else if (dist >= 46) a = 1.0;
        else {
          const t = (dist - 20) / 26;
          a = t * t * (3 - 2 * t);
        }
        alphaBuf[p] = a;
      }
      // Lightweight 1-pass cross feathering to smooth cutout edges
      for (let y = 1; y < h - 1; y++) {
        const row = y * w;
        for (let x = 1; x < w - 1; x++) {
          const p = row + x;
          tmpAlphaBuf[p] = (
            alphaBuf[p] * 2 +
            alphaBuf[p - 1] +
            alphaBuf[p + 1] +
            alphaBuf[p - w] +
            alphaBuf[p + w]
          ) / 6;
        }
      }
      return tmpAlphaBuf;
    };

    const renderFrame = () => {
      if (destroyed) return;
      const vw = video.videoWidth;
      const vh = video.videoHeight;
      if (!vw || !vh) return;
      const maxW = 720;
      const scale = vw > maxW ? maxW / vw : 1;
      const w = Math.max(2, Math.round((vw * scale) / 2) * 2);
      const h = Math.max(2, Math.round((vh * scale) / 2) * 2);
      ensureSize(w, h);

      ctx.drawImage(video, 0, 0, w, h);
      const needPixels = state.denoise || state.bgMode !== 'none';
      if (!needPixels) return;

      const frame = ctx.getImageData(0, 0, w, h);
      const d = frame.data;
      if (!lastFramePixels || lastFramePixels.length !== d.length) {
        lastFramePixels = new Uint8ClampedArray(d.length);
      }
      lastFramePixels.set(d);

      // Motion-adaptive temporal video denoise
      if (state.denoise) {
        if (!prevPixels || prevPixels.length !== d.length) {
          prevPixels = new Uint8ClampedArray(d);
        } else {
          for (let i = 0; i < d.length; i += 4) {
            const dr = d[i] - prevPixels[i];
            const dg = d[i + 1] - prevPixels[i + 1];
            const db = d[i + 2] - prevPixels[i + 2];
            const diff = (dr < 0 ? -dr : dr) + (dg < 0 ? -dg : dg) + (db < 0 ? -db : db);
            if (diff < 34) {
              const nr = prevPixels[i] * 0.62 + d[i] * 0.38;
              const ng = prevPixels[i + 1] * 0.62 + d[i + 1] * 0.38;
              const nb = prevPixels[i + 2] * 0.62 + d[i + 2] * 0.38;
              d[i] = clampByte(nr);
              d[i + 1] = clampByte(ng);
              d[i + 2] = clampByte(nb);
            }
            prevPixels[i] = d[i];
            prevPixels[i + 1] = d[i + 1];
            prevPixels[i + 2] = d[i + 2];
          }
        }
      } else {
        prevPixels = null;
      }

      // Virtual background compositing
      if (state.bgMode !== 'none') {
        if (state.bgMode === 'blur') {
          if (supportsFilter) {
            bgCtx.save();
            bgCtx.filter = 'blur(14px)';
            bgCtx.drawImage(video, -16, -16, w + 32, h + 32);
            bgCtx.restore();
          } else {
            // Safari fallback: downscale-upscale soft blur
            const sw = Math.max(16, Math.round(w / 10));
            const sh = Math.max(9, Math.round(h / 10));
            if (blurSmall.width !== sw || blurSmall.height !== sh) {
              blurSmall.width = sw;
              blurSmall.height = sh;
            }
            blurSmallCtx.drawImage(video, 0, 0, sw, sh);
            bgCtx.imageSmoothingEnabled = true;
            bgCtx.drawImage(blurSmall, 0, 0, w, h);
          }
        } else {
          ensureStaticBg(w, h);
        }
        const bgData = bgCtx.getImageData(0, 0, w, h).data;
        const useCal = bgRefPixels && bgRefW === w && bgRefH === h;
        const mask = useCal
          ? computeCalibratedAlpha(d, bgRefPixels, w, h)
          : computePortraitAlpha(d, w, h);
        for (let p = 0, len = w * h; p < len; p++) {
          const a = mask[p];
          if (a >= 0.995) continue;
          const i = p * 4;
          if (a <= 0.005) {
            d[i] = bgData[i];
            d[i + 1] = bgData[i + 1];
            d[i + 2] = bgData[i + 2];
          } else {
            const inv = 1 - a;
            d[i] = clampByte(d[i] * a + bgData[i] * inv);
            d[i + 1] = clampByte(d[i + 1] * a + bgData[i + 1] * inv);
            d[i + 2] = clampByte(d[i + 2] * a + bgData[i + 2] * inv);
          }
        }
      }

      ctx.putImageData(frame, 0, 0);
    };

    renderFrame();
    timer = setInterval(renderFrame, Math.round(1000 / 24));
    const outStream = canvas.captureStream(24);
    const outTrack = outStream.getVideoTracks()[0] || rawTrack;

    return {
      stream: outStream,
      track: outTrack,
      setOptions(next) {
        if (next && typeof next.denoise === 'boolean') state.denoise = next.denoise;
        if (next && typeof next.bgMode === 'string') {
          state.bgMode = ['none', 'blur', 'studio', 'warm', 'midnight'].includes(next.bgMode) ? next.bgMode : 'none';
          cachedBgMode = '';
        }
      },
      getOptions: () => ({ ...state }),
      calibrateBackground() {
        const vw = video.videoWidth;
        const vh = video.videoHeight;
        if (!vw || !vh) return false;
        const maxW = 720;
        const scale = vw > maxW ? maxW / vw : 1;
        const w = Math.max(2, Math.round((vw * scale) / 2) * 2);
        const h = Math.max(2, Math.round((vh * scale) / 2) * 2);
        ensureSize(w, h);
        bgCtx.drawImage(video, 0, 0, w, h);
        bgRefPixels = new Uint8ClampedArray(bgCtx.getImageData(0, 0, w, h).data);
        bgRefW = w;
        bgRefH = h;
        cachedBgMode = '';
        return true;
      },
      clearBackground() {
        bgRefPixels = null;
        bgRefW = 0;
        bgRefH = 0;
      },
      hasCalibration: () => !!bgRefPixels,
      destroy() {
        if (destroyed) return;
        destroyed = true;
        clearInterval(timer);
        try { video.pause(); video.srcObject = null; } catch (_) {}
        try { outTrack.stop(); } catch (_) {}
      }
    };
  }

  const api = { createAudioProcessor, createVideoProcessor, rgbToYCbCr };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  global.KwikrAv = api;
})(typeof window !== 'undefined' ? window : globalThis);
