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
let baseUrl;

function freePort() {
  return new Promise((resolve) => {
    const srv = createServer().listen(0, '127.0.0.1', () => {
      const { port } = srv.address();
      srv.close(() => resolve(port));
    });
  });
}

before(async () => {
  const port = await freePort();
  const env = { ...process.env, PORT: String(port), CCAAS_HOST, COMPANY_ID: 'test-company', COMPANY_SECRET: SECRET };
  delete env.HOST;
  server = spawn(process.execPath, ['app.js'], { env, stdio: 'ignore' });
  baseUrl = `http://127.0.0.1:${port}`;
  for (let i = 0; i < 100; i++) {
    try {
      await fetch(`${baseUrl}/auth/custom_data`);
      return;
    } catch {
      await new Promise((r) => setTimeout(r, 50));
    }
  }
  throw new Error('app.js did not start');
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
