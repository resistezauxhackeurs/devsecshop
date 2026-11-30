// devsecshop/tests/jwt.test.js
// Abuse-cases JWT (TP6) : signature nulle (alg:none) et secret faible.
// PASSENT sur le code corrigé, ÉCHOUENT sur le code vulnérable.
'use strict';
const test = require('node:test');
const assert = require('node:assert');
const http = require('node:http');
const jwt = require('jsonwebtoken');
const app = require('../src/app');
const { sign } = require('../src/lib/auth');

function get(server, path, cookie) {
  return new Promise((resolve) => {
    http.get(
      { port: server.address().port, path, headers: { Cookie: cookie } },
      (res) => {
        let b = '';
        res.on('data', (c) => (b += c));
        res.on('end', () => resolve({ status: res.statusCode, body: b }));
      }
    );
  });
}

const adminPayload = { uid: 1, username: 'admin', is_admin: true };

test('alg:none : un jeton non signé est rejeté', async () => {
  const s = app.listen(0);
  const none = jwt.sign(adminPayload, '', { algorithm: 'none' });
  const r = await get(s, '/admin', 'session=' + none);
  assert.strictEqual(r.status, 403, 'un jeton alg:none ne doit pas donner admin');
  s.close();
});

test('secret faible : un jeton signé avec le secret par défaut est rejeté', async () => {
  const s = app.listen(0);
  const weak = jwt.sign(adminPayload, 'devsecshop-super-secret-2023', { algorithm: 'HS256' });
  const r = await get(s, '/admin', 'session=' + weak);
  assert.strictEqual(r.status, 403, 'le secret faible ne doit plus être celui en service');
  s.close();
});

test('jeton légitime : accepté', async () => {
  const s = app.listen(0);
  const ok = sign({ id: 1, username: 'admin', is_admin: 1 });
  const r = await get(s, '/admin', 'session=' + ok);
  assert.strictEqual(r.status, 200, 'un jeton correctement signé est accepté');
  s.close();
});
