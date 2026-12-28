/**
 * Kwikr — Zero-Dependency Local A/V DSP & Effects Engine (KwikrAv)
 *  - Audio Denoise (default OFF): gentle HPF + vocal presence EQ + LPF + mild compressor
 *    + smooth downward expander with 140ms hold time (zero pumping/choppiness)
 *  - Video Denoise (default OFF): continuous motion-adaptive temporal IIR grain reduction
 *  - Virtual Background (Blur-only): fast quarter-res feathered portrait matte composited
 *    over smooth bokeh blur (Safari downscale-upscale fallback)
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
(function (global) {
  'use strict';

  function clampByte(v) {
    return v < 0 ? 0 : (v > 255 ? 255 : v);
  }

  function createAudioProcessor(rawStream, opts) {
    const cfg = Object.assign({ enabled: false }, opts || {});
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
    let presence = null;
    let lowpass = null;
    let comp = null;
    let analyser = null;
    let expanderGain = null;
    let fxGain = null;
    let bypassGain = null;
    let timer = 0;
    let destroyed = false;

    try {
      ctx = new AC();
      if (ctx.state === 'suspended') ctx.resume().catch(() => {});
      src = ctx.createMediaStreamSource(new MediaStream([audioTrack]));
      dest = ctx.createMediaStreamDestination();

      // Studio voice chain: HPF 80Hz -> Presence +2.5dB @ 2.8kHz -> LPF 10.8kHz -> mild comp -> smooth expander
      highpass = ctx.createBiquadFilter();
      highpass.type = 'highpass';
      highpass.frequency.value = 80;
      highpass.Q.value = 0.7;

      presence = ctx.createBiquadFilter();
      presence.type = 'peaking';
      presence.frequency.value = 2800;
      presence.gain.value = 2.5;
      presence.Q.value = 1.0;

      lowpass = ctx.createBiquadFilter();
      lowpass.type = 'lowpass';
      lowpass.frequency.value = 10800;
      lowpass.Q.value = 0.7;

      comp = ctx.createDynamicsCompressor();
      comp.threshold.value = -20;
      comp.knee.value = 24;
      comp.ratio.value = 2.5;
      comp.attack.value = 0.008;
      comp.release.value = 0.18;

      analyser = ctx.createAnalyser();
      analyser.fftSize = 512;

      expanderGain = ctx.createGain();
      expanderGain.gain.value = 1.0;

      fxGain = ctx.createGain();
      fxGain.gain.value = enabled ? 1.0 : 0.0;

      bypassGain = ctx.createGain();
      bypassGain.gain.value = enabled ? 0.0 : 1.0;

      src.connect(highpass);
      highpass.connect(presence);
      presence.connect(lowpass);
      lowpass.connect(comp);
      comp.connect(analyser);
      analyser.connect(expanderGain);
      expanderGain.connect(fxGain);
      fxGain.connect(dest);

      src.connect(bypassGain);
      bypassGain.connect(dest);

      const tdBuf = new Float32Array(analyser.fftSize);
      let noiseFloor = 0.006;
      let holdUntil = 0;

      timer = setInterval(() => {
        if (destroyed || !enabled || !ctx || ctx.state === 'closed') return;
        analyser.getFloatTimeDomainData(tdBuf);
        let sum = 0;
        for (let i = 0; i < tdBuf.length; i++) sum += tdBuf[i] * tdBuf[i];
        const rms = Math.sqrt(sum / tdBuf.length);

        if (rms < noiseFloor) {
          noiseFloor = noiseFloor * 0.88 + rms * 0.12;
        } else if (rms < noiseFloor * 1.8) {
          noiseFloor = noiseFloor * 0.994 + rms * 0.006;
        }

        const nowMs = Date.now();
        const openThresh = Math.max(0.011, noiseFloor * 2.1);
        const now = ctx.currentTime;
        if (rms >= openThresh) {
          holdUntil = nowMs + 140; // 140ms hold eliminates chopped word tails
          expanderGain.gain.setTargetAtTime(1.0, now, 0.015);
        } else if (nowMs < holdUntil) {
          expanderGain.gain.setTargetAtTime(1.0, now, 0.02);
        } else {
          // Soft downward expansion (~ -10 dB floor) instead of hard mute
          const ratio = Math.max(0, Math.min(1, rms / Math.max(0.001, openThresh)));
          const target = 0.32 + 0.68 * ratio * ratio;
          expanderGain.gain.setTargetAtTime(target, now, 0.12);
        }
      }, 25);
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
          if (!enabled) expanderGain.gain.setTargetAtTime(1.0, now, 0.01);
        } catch (_) {}
      },
      isEnabled: () => enabled,
      destroy() {
        if (destroyed) return;
        destroyed = true;
        clearInterval(timer);
        try { src.disconnect(); } catch (_) {}
        try { fxGain.disconnect(); } catch (_) {}
        try { bypassGain.disconnect(); } catch (_) {}
        try { ctx.close(); } catch (_) {}
      }
    };
  }

  function createVideoProcessor(rawStream, opts) {
    const cfg = opts || {};
    const state = {
      denoise: !!cfg.denoise,
      blur: !!(cfg.blur || cfg.bgMode === 'blur')
    };
    const rawTrack = rawStream && rawStream.getVideoTracks ? rawStream.getVideoTracks()[0] : null;
    if (!rawTrack || typeof document === 'undefined') {
      return {
        stream: rawStream,
        track: rawTrack,
        setOptions: () => {},
        getOptions: () => ({ ...state }),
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
    const bgCtx = bgCanvas.getContext('2d', { alpha: false });

    // 2-step soft blur fallback canvases for Safari (no ctx.filter)
    const blurStep1 = document.createElement('canvas');
    const blurStep2 = document.createElement('canvas');
    const b1Ctx = blurStep1.getContext('2d', { alpha: false });
    const b2Ctx = blurStep2.getContext('2d', { alpha: false });

    // Quarter-res alpha matte canvas (fast + bilinear smooth edges)
    const maskCanvas = document.createElement('canvas');
    const maskCtx = maskCanvas.getContext('2d', { willReadFrequently: true });
    const fgCanvas = document.createElement('canvas');
    const fgCtx = fgCanvas.getContext('2d');

    let prevPixels = null;
    let mAlpha = null;
    let mTmp = null;
    let destroyed = false;
    let timer = 0;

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

    const ensureSize = (w, h) => {
      if (canvas.width !== w || canvas.height !== h) {
        canvas.width = w;
        canvas.height = h;
        bgCanvas.width = w;
        bgCanvas.height = h;
        fgCanvas.width = w;
        fgCanvas.height = h;
        prevPixels = null;
      }
      const mw = Math.max(32, Math.round(w / 4));
      const mh = Math.max(24, Math.round(h / 4));
      if (maskCanvas.width !== mw || maskCanvas.height !== mh) {
        maskCanvas.width = mw;
        maskCanvas.height = mh;
        mAlpha = new Float32Array(mw * mh);
        mTmp = new Float32Array(mw * mh);
      }
    };

    const drawSoftBlur = (w, h) => {
      if (supportsFilter) {
        bgCtx.save();
        bgCtx.filter = 'blur(16px)';
        bgCtx.drawImage(video, -20, -20, w + 40, h + 40);
        bgCtx.restore();
        return;
      }
      // 2-step progressive downscale/upscale blur avoids blocky edges on Safari
      const s1w = Math.max(48, Math.round(w / 5));
      const s1h = Math.max(27, Math.round(h / 5));
      const s2w = Math.max(24, Math.round(w / 10));
      const s2h = Math.max(14, Math.round(h / 10));
      if (blurStep1.width !== s1w || blurStep1.height !== s1h) {
        blurStep1.width = s1w; blurStep1.height = s1h;
      }
      if (blurStep2.width !== s2w || blurStep2.height !== s2h) {
        blurStep2.width = s2w; blurStep2.height = s2h;
      }
      b1Ctx.imageSmoothingEnabled = true;
      b1Ctx.drawImage(video, 0, 0, s1w, s1h);
      b2Ctx.imageSmoothingEnabled = true;
      b2Ctx.drawImage(blurStep1, 0, 0, s2w, s2h);
      b1Ctx.drawImage(blurStep2, 0, 0, s1w, s1h);
      bgCtx.imageSmoothingEnabled = true;
      bgCtx.drawImage(blurStep1, -8, -8, w + 16, h + 16);
    };

    const buildQuarterMask = (mw, mh) => {
      maskCtx.drawImage(video, 0, 0, mw, mh);
      const img = maskCtx.getImageData(0, 0, mw, mh);
      const d = img.data;
      const cx = mw * 0.5;
      const headCy = mh * 0.35;
      const headRx = mw * 0.21;
      const headRy = mh * 0.27;
      const bodyCy = mh * 0.90;
      const bodyRx = mw * 0.38;
      const bodyRy = mh * 0.45;
      for (let y = 0; y < mh; y++) {
        const dyH = (y - headCy) / headRy;
        const dyB = (y - bodyCy) / bodyRy;
        const row = y * mw;
        for (let x = 0; x < mw; x++) {
          const dx = x - cx;
          const dHead = (dx * dx) / (headRx * headRx) + dyH * dyH;
          const dBody = (dx * dx) / (bodyRx * bodyRx) + dyB * dyB;
          const dist = Math.min(dHead, dBody);
          let a;
          if (dist <= 0.68) a = 1.0;
          else if (dist >= 1.50) a = 0.0;
          else {
            const t = (1.50 - dist) / 0.82;
            a = t * t * (3 - 2 * t);
          }
          if (a > 0.04 && a < 0.96) {
            const i = (row + x) * 4;
            const r = d[i], g = d[i + 1], b = d[i + 2];
            const cb = 128 - 0.168736 * r - 0.331264 * g + 0.5 * b;
            const cr = 128 + 0.5 * r - 0.418688 * g - 0.081312 * b;
            if (cb >= 77 && cb <= 128 && cr >= 132 && cr <= 174) {
              a = Math.min(1, a + 0.38);
            }
          }
          mAlpha[row + x] = a;
        }
      }
      // 2-pass box feathering for silky bokeh transition
      for (let pass = 0; pass < 2; pass++) {
        const srcBuf = pass === 0 ? mAlpha : mTmp;
        const dstBuf = pass === 0 ? mTmp : mAlpha;
        for (let y = 0; y < mh; y++) {
          const ym = Math.max(0, y - 1);
          const yp = Math.min(mh - 1, y + 1);
          for (let x = 0; x < mw; x++) {
            const xm = Math.max(0, x - 1);
            const xp = Math.min(mw - 1, x + 1);
            dstBuf[y * mw + x] = (
              srcBuf[y * mw + x] * 2 +
              srcBuf[y * mw + xm] + srcBuf[y * mw + xp] +
              srcBuf[ym * mw + x] + srcBuf[yp * mw + x]
            ) / 6;
          }
        }
      }
      for (let p = 0, len = mw * mh; p < len; p++) {
        const i = p * 4;
        d[i] = 255; d[i + 1] = 255; d[i + 2] = 255;
        d[i + 3] = Math.round(mAlpha[p] * 255);
      }
      maskCtx.putImageData(img, 0, 0);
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

      // Continuous motion-adaptive temporal IIR denoise (no hard cutoff banding)
      if (state.denoise) {
        const frame = ctx.getImageData(0, 0, w, h);
        const d = frame.data;
        if (!prevPixels || prevPixels.length !== d.length) {
          prevPixels = new Uint8ClampedArray(d);
        } else {
          for (let i = 0; i < d.length; i += 4) {
            const dr = d[i] - prevPixels[i];
            const dg = d[i + 1] - prevPixels[i + 1];
            const db = d[i + 2] - prevPixels[i + 2];
            const diff = (dr < 0 ? -dr : dr) + (dg < 0 ? -dg : dg) + (db < 0 ? -db : db);
            if (diff < 42) {
              const wt = 0.58 * (1 - diff / 42);
              const inv = 1 - wt;
              d[i] = clampByte(prevPixels[i] * wt + d[i] * inv);
              d[i + 1] = clampByte(prevPixels[i + 1] * wt + d[i + 1] * inv);
              d[i + 2] = clampByte(prevPixels[i + 2] * wt + d[i + 2] * inv);
            }
            prevPixels[i] = d[i];
            prevPixels[i + 1] = d[i + 1];
            prevPixels[i + 2] = d[i + 2];
          }
          ctx.putImageData(frame, 0, 0);
        }
      } else {
        prevPixels = null;
      }

      // Fast smooth bokeh blur compositing via GPU-accelerated destination-in mask
      if (state.blur) {
        drawSoftBlur(w, h);
        const mw = maskCanvas.width;
        const mh = maskCanvas.height;
        buildQuarterMask(mw, mh);
        fgCtx.globalCompositeOperation = 'source-over';
        fgCtx.drawImage(canvas, 0, 0, w, h);
        fgCtx.globalCompositeOperation = 'destination-in';
        fgCtx.imageSmoothingEnabled = true;
        fgCtx.drawImage(maskCanvas, 0, 0, w, h);
        fgCtx.globalCompositeOperation = 'source-over';

        ctx.drawImage(bgCanvas, 0, 0, w, h);
        ctx.drawImage(fgCanvas, 0, 0, w, h);
      }
    };

    renderFrame();
    timer = setInterval(renderFrame, Math.round(1000 / 24));
    const outStream = canvas.captureStream(24);
    const outTrack = outStream.getVideoTracks()[0] || rawTrack;

    return {
      stream: outStream,
      track: outTrack,
      setOptions(next) {
        if (!next) return;
        if (typeof next.denoise === 'boolean') state.denoise = next.denoise;
        if (typeof next.blur === 'boolean') state.blur = next.blur;
        if (typeof next.bgMode === 'string') state.blur = next.bgMode === 'blur';
      },
      getOptions: () => ({ ...state }),
      destroy() {
        if (destroyed) return;
        destroyed = true;
        clearInterval(timer);
        try { video.pause(); video.srcObject = null; } catch (_) {}
        try { outTrack.stop(); } catch (_) {}
      }
    };
  }

  const api = { createAudioProcessor, createVideoProcessor };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  global.KwikrAv = api;
})(typeof window !== 'undefined' ? window : globalThis);
