import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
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

test('collector discards requests declaring Do Not Track before sending visitor data', async (t) => {
  intercept(t, () => assert.fail('Do Not Track request reached upstream'));
  const request = new Request(`${site}/u/c`, {
    method: 'POST',
    body: '{"type":"event"}',
    headers: { DNT: '1', 'CF-Connecting-IP': '192.0.2.42', 'User-Agent': 'Test browser' },
  });
  const response = await worker.fetch(request);
  assert.equal(response.status, 204);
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
  for (const path of ['/', '/proof.html?view=full', '/u/m.js?ignored=yes', '/u/m.js/', '/u/c/extra']) {
    const request = new Request(site + path, { headers: extraHeaders });
    const asset = new Response('static asset');
    const env = { ASSETS: { fetch(original) {
      assert.equal(original, request);
      return asset;
    } } };
    assert.equal(await worker.fetch(request, env), asset);
  }
});

test('the site publishes its security contact as UTF-8 plain text', async () => {
  const root = new URL('../site/', import.meta.url);
  assert.match(await readFile(new URL('.well-known/security.txt', root), 'utf8'), /^Contact: mailto:/m);
  const headers = await readFile(new URL('_headers', root), 'utf8');
  assert.match(headers, /^\/\.well-known\/security\.txt\r?\n\s+Content-Type: text\/plain; charset=utf-8\r?$/m);
});

test('collector rejects other methods without fetching', async (t) => {
  intercept(t, () => assert.fail('unexpected upstream fetch'));
  for (const method of ['GET', 'HEAD', 'OPTIONS']) {
    const response = await worker.fetch(new Request(`${site}/u/c`, { method }));
    assert.equal(response.status, 405, method);
    assert.equal(response.headers.get('Allow'), 'POST');
  }
});
