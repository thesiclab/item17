import assert from 'node:assert/strict';
import { test } from 'node:test';
import worker from './index.mjs';

const site = 'https://example.org';
const extraHeaders = {
  Authorization: 'Bearer fixture',
  Cookie: 'session=fixture',
  Referer: `${site}/proof?private=query`,
  'X-Forwarded-For': '198.51.100.8',
};

function intercept(t, handler) {
  t.mock.method(globalThis, 'fetch', handler);
}

test('script GET uses the fixed upstream and passes only script request and response headers', async (t) => {
  let calls = 0;
  intercept(t, (url, init) => {
    calls++;
    assert.equal(url, 'https://mabus.ai/u/m.js');
    assert.equal(init.method, 'GET');
    assert.equal(init.redirect, 'manual');
    assert.equal(init.body, undefined);
    assert.deepEqual(Object.fromEntries(init.headers), { 'user-agent': 'Test browser' });
    return new Response('// tracker', {
      headers: {
        'Content-Type': 'text/javascript',
        'Cache-Control': 'public, max-age=60',
        ETag: '"tracker"',
        'Set-Cookie': 'session=fixture',
        'X-Extra': 'upstream metadata',
      },
    });
  });

  const response = await worker.fetch(new Request(`${site}/u/m.js?ignored=yes`, {
    headers: {
      ...extraHeaders,
      'User-Agent': 'Test browser',
      'Content-Type': 'text/plain',
      'x-umami-cache': 'collector-only',
    },
  }));
  assert.equal(calls, 1);
  assert.equal(response.status, 200);
  assert.equal(await response.text(), '// tracker');
  assert.deepEqual(Object.fromEntries(response.headers), {
    'content-type': 'text/javascript',
    'cache-control': 'public, max-age=60',
    etag: '"tracker"',
  });
});

test('collector POST streams the original body and forwards only trusted IP and protocol headers', async (t) => {
  const payload = '{"type":"event","payload":{"url":"/proof/"}}';
  const request = new Request(`${site}/u/c?ignored=yes`, {
    method: 'POST',
    body: payload,
    headers: {
      ...extraHeaders,
      'User-Agent': 'Test browser',
      'CF-Connecting-IP': '192.0.2.42',
      'Content-Type': 'application/json',
      'x-umami-website-id': 'website-fixture',
      'x-umami-hostname': 'example.org',
      'x-umami-cache': 'cache-fixture',
    },
  });
  let calls = 0;
  intercept(t, async (url, init) => {
    calls++;
    assert.equal(url, 'https://mabus.ai/u/c');
    const forwarded = new Request(url, init);
    assert.equal(forwarded.method, 'POST');
    assert.equal(forwarded.redirect, 'manual');
    assert.equal(init.body, request.body);
    assert.deepEqual(Object.fromEntries(forwarded.headers), {
      'content-type': 'application/json',
      'user-agent': 'Test browser',
      'x-forwarded-for': '192.0.2.42',
      'x-umami-website-id': 'website-fixture',
      'x-umami-hostname': 'example.org',
      'x-umami-cache': 'cache-fixture',
    });
    assert.equal(await forwarded.text(), payload);
    return new Response(null, { status: 204, headers: { 'Cache-Control': 'no-store' } });
  });

  const response = await worker.fetch(request);
  assert.equal(calls, 1);
  assert.equal(response.status, 204);
  assert.equal(response.body, null);
  assert.equal(response.headers.get('Cache-Control'), 'no-store');
});

test('collector does not invent optional headers or expose upstream redirect and cookie headers', async (t) => {
  let calls = 0;
  intercept(t, (url, init) => {
    calls++;
    assert.deepEqual([...init.headers], []);
    return new Response(null, {
      status: 307,
      headers: { Location: 'https://example.net/', 'Set-Cookie': 'session=fixture' },
    });
  });
  const response = await worker.fetch(new Request(`${site}/u/c`, { method: 'POST', headers: extraHeaders }));
  assert.equal(calls, 1);
  assert.equal(response.status, 307);
  assert.deepEqual([...response.headers], []);
});

test('other paths go to ASSETS without changing the request or response', async (t) => {
  intercept(t, () => assert.fail('unexpected upstream fetch'));
  for (const path of ['/', '/proof.html?view=full', '/u/m.js/', '/u/c/extra']) {
    const request = new Request(site + path, { headers: extraHeaders });
    const asset = new Response('static asset');
    const env = { ASSETS: { fetch(original) {
      assert.equal(original, request);
      return asset;
    } } };
    assert.equal(await worker.fetch(request, env), asset);
  }
});

test('wrong methods return 405 with the route-specific Allow header without fetching', async (t) => {
  intercept(t, () => assert.fail('unexpected upstream fetch'));
  const env = { ASSETS: { fetch() { assert.fail('unexpected asset fetch'); } } };
  for (const [path, allow, methods] of [
    ['/u/m.js', 'GET', ['HEAD', 'POST', 'OPTIONS']],
    ['/u/c', 'POST', ['GET', 'HEAD', 'OPTIONS']],
  ]) {
    for (const method of methods) {
      const response = await worker.fetch(new Request(site + path, { method }), env);
      assert.equal(response.status, 405, `${method} ${path}`);
      assert.equal(response.headers.get('Allow'), allow);
    }
  }
});
