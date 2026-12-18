/**
 * Copyright 2026 Google LLC
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

// Starts the real `app.js` dev server as a child process and exercises the
// `/auth/*` endpoints the demos call. Run with `npm test`.

import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import http from 'node:http';
import { createServer } from 'node:net';
import jwt from 'jsonwebtoken';

const SECRET = 'test-secret';
const CCAAS_HOST = 'test.example.com';
const IDENTITY = {
  identifier: 'test@email.com',
  name: 'Test user',
  email: 'test@user.com',
  phone: '18008675309',
};
const CUSTOM_DATA = { orderid: { label: 'Order ID', value: '12345' } };

let server;
let serverStderr;
let baseUrl;

// Resolves with a free port on `host`, or rejects if `host` can't be bound.
function freePort(host = '127.0.0.1') {
  return new Promise((resolve, reject) => {
    const srv = createServer().on('error', reject).listen(0, host, () => {
      const { port } = srv.address();
      srv.close(() => resolve(port));
    });
  });
}

// Spawns app.js on a free port with the test settings plus `env`. HOST is set
// on purpose: the server must ignore a generic HOST that it inherits.
async function spawnApp(env = {}) {
  const port = await freePort();
  const inherited = { ...process.env };
  delete inherited.DEMO_BIND_HOST;
  const child = spawn(process.execPath, ['app.js'], {
    env: {
      ...inherited,
      HOST: '127.0.0.2',
      PORT: String(port),
      CCAAS_HOST,
      COMPANY_ID: 'test-company',
      COMPANY_SECRET: SECRET,
      ...env,
    },
    stdio: ['ignore', 'ignore', 'pipe'],
  });
  let stderr = '';
  child.stderr.on('data', (chunk) => {
    stderr += chunk;
  });
  return { child, port, stderr: () => stderr };
}

// Resolves once `url` answers at all, or throws if it never does.
async function waitUntilUp(url) {
  for (let i = 0; i < 100; i++) {
    try {
      await fetch(url);
      return;
    } catch {
      await new Promise((r) => setTimeout(r, 50));
    }
  }
  throw new Error(`app.js did not answer at ${url}`);
}

before(async () => {
  const app = await spawnApp();
  server = app.child;
  serverStderr = app.stderr;
  baseUrl = `http://127.0.0.1:${app.port}`;
  await waitUntilUp(`${baseUrl}/auth/custom_data`);
});

after(() => server.kill());

function post(path, body) {
  return fetch(`${baseUrl}${path}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
}

async function verifiedClaims(res) {
  assert.equal(res.status, 200);
  const claims = jwt.verify((await res.json()).token, SECRET, { algorithms: ['HS256'] });
  assert.equal(claims.iss, CCAAS_HOST);
  assert.equal(claims.exp - claims.iat, 600);
  const { iss, iat, exp, ...rest } = claims;
  return rest;
}

test('POST /auth/token signs the demo identity payload', async () => {
  assert.deepEqual(await verifiedClaims(await post('/auth/token', { payload: IDENTITY })), IDENTITY);
});

test('POST /auth/custom_data signs the demo customData as custom_data', async () => {
  const claims = await verifiedClaims(await post('/auth/custom_data', { customData: CUSTOM_DATA }));
  assert.deepEqual(claims, { custom_data: CUSTOM_DATA });
});

test('POST /auth/custom_data accepts an empty customData object', async () => {
  assert.deepEqual(await verifiedClaims(await post('/auth/custom_data', { customData: {} })), { custom_data: {} });
});

test('POST /auth/custom_data keeps an optional documented type field', async () => {
  const customData = { tier: { label: 'Tier', value: 3, type: 'number' } };
  assert.deepEqual(await verifiedClaims(await post('/auth/custom_data', { customData })), { custom_data: customData });
});

test('requests with a foreign Host header (DNS rebinding) get 403', async () => {
  // fetch() ignores a custom Host header, so use node:http directly.
  const status = await new Promise((resolve, reject) => {
    http.get(`${baseUrl}/auth/custom_data`, { headers: { Host: 'evil.example' } }, (res) => {
      res.resume();
      resolve(res.statusCode);
    }).on('error', reject);
  });
  assert.equal(status, 403);
});

test('malformed JSON returns a 400 JSON error, not a stack trace', async () => {
  const res = await fetch(`${baseUrl}/auth/token`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: '{"payload":',
  });
  assert.equal(res.status, 400);
  assert.deepEqual(await res.json(), { error: 'invalid JSON body' });
});

test('the default bind ignores an inherited HOST and prints no exposure warning', () => {
  // before() started app.js with HOST=127.0.0.2, and it answers on 127.0.0.1.
  assert.doesNotMatch(serverStderr(), /WARNING/);
});

test('a non-loopback DEMO_BIND_HOST prints an exposure warning at startup', async () => {
  // 192.0.2.1 is a documentation address (RFC 5737) that no interface has, so
  // the warning prints and then listen() fails without exposing anything.
  const app = await spawnApp({ DEMO_BIND_HOST: '192.0.2.1' });
  await Promise.race([once(app.child, 'close'), new Promise((r) => setTimeout(r, 5000).unref())]);
  app.child.kill();
  assert.match(app.stderr(), /WARNING: DEMO_BIND_HOST=192\.0\.2\.1 /);
});

for (const bindHost of ['::1', '0:0:0:0:0:0:0:1', '::1%lo']) {
  test(`DEMO_BIND_HOST=${bindHost} accepts the [::1] Host header that browsers send`, async (t) => {
    if (!(await freePort(bindHost).then(() => true, () => false))) {
      t.skip(`${bindHost} can't be bound here`);
      return;
    }
    const app = await spawnApp({ DEMO_BIND_HOST: bindHost });
    const url = `http://[::1]:${app.port}/auth/custom_data`;
    try {
      await waitUntilUp(url);
      assert.equal((await fetch(url)).status, 200);
    } finally {
      app.child.kill();
    }
  });
}

test('a static page with a failed precondition keeps its own error, not a body error', async () => {
  const res = await fetch(`${baseUrl}/basic.html`, { headers: { 'If-Match': '"no-such-etag"' } });
  assert.equal(res.status, 412);
  assert.doesNotMatch(await res.text(), /invalid request body/);
});

const BODY_ERRORS = {
  'a body over the size limit': {
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ payload: { ...IDENTITY, name: 'x'.repeat(200 * 1024) } }),
    status: 413,
    error: 'request body too large',
  },
  'an unsupported charset': {
    headers: { 'Content-Type': 'application/json; charset=latin1' },
    body: JSON.stringify({ payload: IDENTITY }),
    status: 415,
    error: 'unsupported request body encoding',
  },
  'an unsupported content encoding': {
    headers: { 'Content-Type': 'application/json', 'Content-Encoding': 'br' },
    body: JSON.stringify({ payload: IDENTITY }),
    status: 415,
    error: 'unsupported request body encoding',
  },
  'a body that fails to decompress': {
    headers: { 'Content-Type': 'application/json', 'Content-Encoding': 'gzip' },
    body: 'not gzip',
    status: 400,
    error: 'invalid request body',
  },
};

for (const [name, { headers, body, status, error }] of Object.entries(BODY_ERRORS)) {
  test(`${name} returns a ${status} JSON error, not a stack trace`, async () => {
    const res = await fetch(`${baseUrl}/auth/token`, { method: 'POST', headers, body });
    assert.equal(res.status, status);
    assert.deepEqual(await res.json(), { error });
  });
}

test('GET /auth/custom_data still signs the static example', async () => {
  const claims = await verifiedClaims(await fetch(`${baseUrl}/auth/custom_data`));
  assert.deepEqual(claims, { custom_data: { version: { label: 'Version', value: '1.0.0' } } });
});

const BAD_TOKEN_BODIES = {
  'array body': [IDENTITY],
  'null body': null,
  'missing payload': {},
  'null payload': { payload: null },
  'array payload': { payload: [IDENTITY] },
  'string payload': { payload: 'x' },
  'extra top-level key': { payload: IDENTITY, admin: true },
  'iss override': { payload: { ...IDENTITY, iss: 'evil' } },
  'sub override': { payload: { ...IDENTITY, sub: 'other-user' } },
  'aud override': { payload: { ...IDENTITY, aud: 'other' } },
  'exp override': { payload: { ...IDENTITY, exp: 9999999999 } },
  'admin claim': { payload: { ...IDENTITY, admin: true } },
  'role claim': { payload: { ...IDENTITY, role: 'admin' } },
  'missing identifier': { payload: { name: 'Test user' } },
  'empty identifier': { payload: { ...IDENTITY, identifier: '' } },
  'non-string email': { payload: { ...IDENTITY, email: { $ne: '' } } },
  'oversized name': { payload: { ...IDENTITY, name: 'x'.repeat(10000) } },
  '__proto__ key': JSON.parse(`{"payload":{"identifier":"a","__proto__":{"admin":true}}}`),
};

for (const [name, body] of Object.entries(BAD_TOKEN_BODIES)) {
  test(`POST /auth/token rejects ${name} with 400`, async () => {
    assert.equal((await post('/auth/token', body)).status, 400);
  });
}

const BAD_CUSTOM_DATA_BODIES = {
  'array body': [CUSTOM_DATA],
  'null body': null,
  'missing customData': {},
  'raw claims body (pre-fix shape)': { iss: 'evil', sub: 'other-user', admin: true },
  'extra top-level key': { customData: CUSTOM_DATA, role: 'admin' },
  'null customData': { customData: null },
  'array customData': { customData: [CUSTOM_DATA] },
  'string customData': { customData: 'x' },
  'entry not an object': { customData: { orderid: 'x' } },
  'entry missing value': { customData: { orderid: { label: 'Order ID' } } },
  'entry extra field': { customData: { orderid: { label: 'a', value: 'b', admin: true } } },
  'nested object value': { customData: { orderid: { label: 'a', value: { admin: true } } } },
  'oversized value': { customData: { orderid: { label: 'a', value: 'x'.repeat(10000) } } },
  'too many keys': {
    customData: Object.fromEntries(Array.from({ length: 51 }, (_, i) => [`k${i}`, { label: 'a', value: 'b' }])),
  },
  '__proto__ key': JSON.parse(`{"customData":{"__proto__":{"label":"a","value":"b"}}}`),
  'reserved_ trusted flag': { customData: { reserved_verified_customer: { label: 'Verified', value: true } } },
  'non-string type': { customData: { orderid: { label: 'a', value: 'b', type: 1 } } },
  'constructor key': { customData: { constructor: { label: 'a', value: 'b' } } },
  'prototype key': { customData: { prototype: { label: 'a', value: 'b' } } },
};

for (const [name, body] of Object.entries(BAD_CUSTOM_DATA_BODIES)) {
  test(`POST /auth/custom_data rejects ${name} with 400`, async () => {
    assert.equal((await post('/auth/custom_data', body)).status, 400);
  });
}
