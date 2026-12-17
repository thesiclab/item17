const upstreamOrigin = 'https://mabus.ai';
const collectorHeaders = ['Content-Type', 'x-umami-website-id', 'x-umami-hostname', 'x-umami-cache'];
const responseHeaders = ['Content-Type', 'Cache-Control', 'ETag'];

function copyHeader(from, to, name, target = name) {
  const value = from.get(name);
  if (value !== null) to.set(target, value);
}

export default {
  async fetch(request, env) {
    const { pathname } = new URL(request.url);
    const allow = pathname === '/u/m.js' ? 'GET' : pathname === '/u/c' ? 'POST' : null;
    if (allow === null) return env.ASSETS.fetch(request);
    if (request.method !== allow) {
      return new Response(null, { status: 405, headers: { Allow: allow } });
    }

    const headers = new Headers();
    copyHeader(request.headers, headers, 'User-Agent');
    // Trust Cloudflare's client address, not an incoming X-Forwarded-For chain.
    copyHeader(request.headers, headers, 'CF-Connecting-IP', 'X-Forwarded-For');
    const init = { method: allow, headers, redirect: 'manual' };
    if (allow === 'POST') {
      for (const name of collectorHeaders) copyHeader(request.headers, headers, name);
      init.body = request.body;
      init.duplex = 'half';
    }
    const upstream = await fetch(upstreamOrigin + pathname, init);

    const outgoing = new Headers();
    for (const name of responseHeaders) copyHeader(upstream.headers, outgoing, name);
    return new Response(upstream.body, { status: upstream.status, headers: outgoing });
  },
};
