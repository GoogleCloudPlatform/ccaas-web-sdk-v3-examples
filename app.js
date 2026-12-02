/**
 * Copyright 2025 Google LLC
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

import express from 'express'
import serveStatic from 'serve-static'
import { stringReplace } from 'string-replace-middleware'
import jwt from 'jsonwebtoken'

const port = process.env.PORT || 3000;
// Loopback by default so the demo signer is not reachable from the network.
const bindHost = process.env.HOST || '127.0.0.1';
const host = process.env.CCAAS_HOST;
const secret = process.env.COMPANY_SECRET;
const companyId = process.env.COMPANY_ID;

if (!companyId) {
  console.error('Please config `.env` file and specify the COMPANY_ID.')
  process.exit(1)
}

if (!host) {
  console.error('Please config `.env` file and specify the CCaaS host CCAAS_HOST.')
  process.exit(1)
}

if (!secret) {
  console.error('Please config `.env` file and specify the COMPANY_SECRET.')
  process.exit(1)
}

const app = express();

app.use(stringReplace({
  '$COMPANY_ID': companyId,
  '$CCAAS_HOST': host
}));
// Reject requests whose Host header is not this server, so a DNS-rebinding
// page cannot reach the signing routes through the loopback bind.
const allowedHosts = new Set([`localhost:${port}`, `127.0.0.1:${port}`, `${bindHost}:${port}`]);
app.use(function (req, res, next) {
  if (!allowedHosts.has(req.headers.host)) {
    res.status(403).json({ error: 'unexpected Host header' });
    return;
  }
  next();
});
app.use(serveStatic('demos'));
app.use(express.json());

// SECURITY WARNING: this is a local demo server only. The `/auth/*` routes
// sign JWTs with COMPANY_SECRET for anyone who can reach them. Before any
// non-local use, replace this placeholder with your real authentication or
// session check, and derive the user identity and custom data on the server
// from that session instead of trusting the request body.
function requireAuthenticatedUser(req, res, next) {
  next();
}

const TOKEN_TTL_SECONDS = 600;
const IDENTITY_FIELDS = ['identifier', 'name', 'email', 'phone'];
const MAX_STRING_LENGTH = 1024;
const MAX_CUSTOM_DATA_KEYS = 50;
const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

class BadRequest extends Error {}

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

// Throws BadRequest unless `value` is a plain object whose keys are all in
// `allowed`.
function checkKeys(value, allowed, what) {
  if (!isPlainObject(value)) {
    throw new BadRequest(`${what} must be a JSON object`);
  }
  const unexpected = Object.keys(value).filter((key) => !allowed.includes(key));
  if (unexpected.length > 0) {
    throw new BadRequest(`${what} has unsupported fields: ${unexpected.join(', ')}`);
  }
}

function checkString(value, what) {
  if (typeof value !== 'string' || value.length === 0 || value.length > MAX_STRING_LENGTH) {
    throw new BadRequest(`${what} must be a non-empty string of at most ${MAX_STRING_LENGTH} characters`);
  }
}

// Returns a new object with only the allowlisted identity fields.
function sanitizeIdentity(body) {
  checkKeys(body, ['payload'], 'request body');
  const payload = body.payload;
  checkKeys(payload, IDENTITY_FIELDS, 'payload');
  if (payload.identifier === undefined) {
    throw new BadRequest('payload.identifier is required');
  }
  const identity = {};
  for (const field of IDENTITY_FIELDS) {
    if (payload[field] !== undefined) {
      checkString(payload[field], `payload.${field}`);
      identity[field] = payload[field];
    }
  }
  return identity;
}

// Returns a new `{ key: { label, value, type? } }` object. The demos send
// `{ label, value }`.
function sanitizeCustomData(body) {
  checkKeys(body, ['customData'], 'request body');
  const customData = body.customData;
  if (!isPlainObject(customData)) {
    throw new BadRequest('customData must be a JSON object');
  }
  const keys = Object.keys(customData);
  if (keys.length > MAX_CUSTOM_DATA_KEYS) {
    throw new BadRequest(`customData supports at most ${MAX_CUSTOM_DATA_KEYS} entries`);
  }
  const sanitized = {};
  for (const key of keys) {
    // `reserved_*` keys (for example reserved_verified_customer) are trusted
    // flags that only your server may set after its own checks.
    if (FORBIDDEN_KEYS.has(key) || key.startsWith('reserved_') || key.length > MAX_STRING_LENGTH) {
      throw new BadRequest(`customData key is not allowed: ${key.slice(0, 64)}`);
    }
    const entry = customData[key];
    checkKeys(entry, ['label', 'value', 'type'], `customData.${key}`);
    checkString(entry.label, `customData.${key}.label`);
    if (entry.type !== undefined) {
      checkString(entry.type, `customData.${key}.type`);
    }
    const { value } = entry;
    if (typeof value === 'string') {
      checkString(value, `customData.${key}.value`);
    } else if (!Number.isFinite(value) && typeof value !== 'boolean') {
      throw new BadRequest(`customData.${key}.value must be a string, number, or boolean`);
    }
    sanitized[key] = { label: entry.label, value };
    if (entry.type !== undefined) {
      sanitized[key].type = entry.type;
    }
  }
  return sanitized;
}

// Signs `claims` after adding server-controlled iss, iat, and exp.
function signWithServerClaims(claims) {
  const iat = Math.floor(Date.now() / 1000) - 5;
  const payload = { ...claims, iss: host, iat, exp: iat + TOKEN_TTL_SECONDS };
  return jwt.sign(payload, secret, { algorithm: 'HS256' });
}

// Wraps a handler that returns JWT claims so BadRequest becomes a 400.
function signedTokenRoute(buildClaims) {
  return function (req, res) {
    let claims;
    try {
      claims = buildClaims(req);
    } catch (err) {
      if (err instanceof BadRequest) {
        res.status(400).json({ error: err.message });
        return;
      }
      throw err;
    }
    res.json({ token: signWithServerClaims(claims) });
  };
}

// SECURITY WARNING: see requireAuthenticatedUser above.
app.post('/auth/token', requireAuthenticatedUser, signedTokenRoute(
  (req) => sanitizeIdentity(req.body)));

app.get('/auth/custom_data', signedTokenRoute(function () {
  console.log("GET /auth/custom_data");
  return {
    custom_data: {
      version: {
        label: 'Version',
        value: '1.0.0'
      }
    }
  };
}));

// SECURITY WARNING: see requireAuthenticatedUser above.
app.post('/auth/custom_data', requireAuthenticatedUser, signedTokenRoute(function (req) {
  console.log("POST /auth/custom_data");
  return { custom_data: sanitizeCustomData(req.body) };
}));

// Return malformed JSON bodies as a 400 without Express's HTML stack trace.
app.use(function (err, req, res, next) {
  if (err.type === 'entity.parse.failed') {
    res.status(400).json({ error: 'invalid JSON body' });
    return;
  }
  next(err);
});

app.listen(port, bindHost, function () {
  console.log(`Google CCaaS demo listening at http://${bindHost}:${port}`);
  console.log(`CCaaS host: ${host}`);
});
