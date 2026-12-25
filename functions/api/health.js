export async function onRequestGet() {
  return new Response(
    JSON.stringify({
      ok: true,
      protocol: 'KTP/1',
      edge: true,
      surface: 'pages',
      version: '3.0.0',
      capabilities: { tcp: true, proxy: true, probe: true, lanTcp: false }
    }),
    {
      status: 200,
      headers: {
        'content-type': 'application/json; charset=utf-8',
        'cache-control': 'no-store'
      }
    }
  );
}
