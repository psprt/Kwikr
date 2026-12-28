/**
 * Kwikr — Optional Local Audio & Video Denoise Processors
 *  - Audio Denoise (default OFF): gentle HPF + vocal presence EQ + LPF + mild compressor
 *    + smooth downward expander with 140ms hold time (zero pumping/choppiness)
 *  - Video Denoise (default OFF): continuous motion-adaptive temporal IIR grain reduction
 *    (offscreen-mounted <video> for reliable iOS/iPadOS Safari frame decoding)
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
          holdUntil = nowMs + 140;
          expanderGain.gain.setTargetAtTime(1.0, now, 0.015);
        } else if (nowMs < holdUntil) {
          expanderGain.gain.setTargetAtTime(1.0, now, 0.02);
        } else {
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
    const state = { denoise: !!cfg.denoise };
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
    video.setAttribute('playsinline', '');
    video.setAttribute('webkit-playsinline', '');
    video.setAttribute('muted', '');
    video.muted = true;
    video.playsInline = true;
    video.autoplay = true;
    // Keep mounted offscreen so iOS/iPadOS Safari actively decodes camera frames
    video.style.cssText = 'position:fixed;left:-4px;top:-4px;width:2px;height:2px;opacity:0.001;pointer-events:none;z-index:-1;';
    if (document.body) document.body.appendChild(video);
    video.srcObject = new MediaStream([rawTrack]);
    video.play().catch(() => {});

    const canvas = document.createElement('canvas');
    canvas.width = 640;
    canvas.height = 360;
    const ctx = canvas.getContext('2d', { willReadFrequently: true, alpha: false });

    let prevPixels = null;
    let destroyed = false;
    let timer = 0;

    const renderFrame = () => {
      if (destroyed) return;
      const vw = video.videoWidth;
      const vh = video.videoHeight;
      if (video.readyState < 2 || !vw || !vh) return;
      const maxW = 720;
      const scale = vw > maxW ? maxW / vw : 1;
      const w = Math.max(2, Math.round((vw * scale) / 2) * 2);
      const h = Math.max(2, Math.round((vh * scale) / 2) * 2);
      if (canvas.width !== w || canvas.height !== h) {
        canvas.width = w;
        canvas.height = h;
        prevPixels = null;
      }

      ctx.drawImage(video, 0, 0, w, h);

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
      },
      getOptions: () => ({ ...state }),
      destroy() {
        if (destroyed) return;
        destroyed = true;
        clearInterval(timer);
        try { video.pause(); video.srcObject = null; } catch (_) {}
        try { if (video.parentNode) video.parentNode.removeChild(video); } catch (_) {}
        try { outTrack.stop(); } catch (_) {}
      }
    };
  }

  const api = { createAudioProcessor, createVideoProcessor };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  global.KwikrAv = api;
})(typeof window !== 'undefined' ? window : globalThis);
