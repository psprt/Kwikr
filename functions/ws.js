const enc = new TextEncoder();

function normalizeLanIp(raw) {
  const ip = String(raw || '').trim().toLowerCase();
  if (!ip) return 'local';
  // Group IPv6 addresses by /64 prefix so privacy-extension rotations stay in the same LAN room
  if (ip.includes(':') && !ip.startsWith('::ffff:')) {
    const parts = ip.split(':');
    const left = ip.includes('::') ? ip.split('::')[0].split(':').filter(Boolean) : parts;
    return `${left.slice(0, 4).join(':')}::/64`;
  }
  return ip.replace(/^::ffff:/, '');
}

async function sha256Hex(str) {
  const buf = await crypto.subtle.digest('SHA-256', enc.encode(str));
  return Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function sanitizeSpace(raw) {
  if (!raw) return '';
  const cleaned = String(raw).toUpperCase().replace(/[^A-Z0-9]/g, '');
  if (cleaned.length < 6 || cleaned.length > 32) return '';
  return cleaned;
}

export async function onRequest(context) {
  const { request, env } = context;
  const upgrade = request.headers.get('Upgrade');
  if (!upgrade || upgrade.toLowerCase() !== 'websocket') {
    return new Response('Expected WebSocket upgrade', { status: 426 });
  }

  const url = new URL(request.url);
  const space = sanitizeSpace(url.searchParams.get('space'));
  let roomName;
  let rt;
  let rh;

  if (space) {
    roomName = `space:${space}`;
    rt = 'space';
    rh = space;
  } else {
    const rawIp =
      request.headers.get('CF-Connecting-IP') ||
      (request.headers.get('X-Forwarded-For') || '').split(',')[0].trim() ||
      'local';
    const ip = normalizeLanIp(rawIp);
    const hash = await sha256Hex(`kwikr-lan-v1:${ip}`);
    roomName = `lan:${hash}`;
    rt = 'lan';
    rh = hash.slice(0, 6).toUpperCase();
  }

  const id = env.KWIKR_ROOM.idFromName(roomName);
  const stub = env.KWIKR_ROOM.get(id);
  const forwardUrl = new URL(request.url);
  forwardUrl.searchParams.set('rt', rt);
  forwardUrl.searchParams.set('rh', rh);
  return stub.fetch(new Request(forwardUrl.toString(), request));
}
