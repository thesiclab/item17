const collectorUrl = 'https://mabus.ai/u/c';
const collectorHeaders = ['User-Agent', 'Content-Type', 'x-umami-website-id', 'x-umami-hostname', 'x-umami-cache'];
const responseHeaders = ['Content-Type', 'Cache-Control', 'ETag'];

function copyHeader(from, to, name, target = name) {
  const value = from.get(name);
  if (value !== null) to.set(target, value);
}

export default {
  async fetch(request, env) {
    if (new URL(request.url).pathname !== '/u/c') return env.ASSETS.fetch(request);
    if (request.method !== 'POST') {
      return new Response(null, { status: 405, headers: { Allow: 'POST' } });
    }
    if (request.headers.get('DNT') === '1') return new Response(null, { status: 204 });

    const headers = new Headers();
    for (const name of collectorHeaders) copyHeader(request.headers, headers, name);
    // Trust Cloudflare's client address, not an incoming X-Forwarded-For chain.
    copyHeader(request.headers, headers, 'CF-Connecting-IP', 'X-Forwarded-For');
    const upstream = await fetch(collectorUrl, {
      method: 'POST',
      headers,
      body: request.body,
      duplex: 'half',
      redirect: 'manual',
    });

    const outgoing = new Headers();
    for (const name of responseHeaders) copyHeader(upstream.headers, outgoing, name);
    return new Response(upstream.body, { status: upstream.status, headers: outgoing });
  },
};
