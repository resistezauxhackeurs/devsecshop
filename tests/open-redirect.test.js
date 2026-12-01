// devsecshop/tests/open-redirect.test.js
// Abuse-case (TP4) : la redirection post-login (`next`) ne doit mener qu'en interne.
// Ces tests PASSENT sur le code corrigé et ÉCHOUENT sur le code vulnérable.
'use strict';
const test = require('node:test');
const assert = require('node:assert');
const http = require('node:http');
const app = require('../src/app');

function login(server, next) {
  const body = 'username=alice&password=password&next=' + encodeURIComponent(next);
  return new Promise((resolve) => {
    const r = http.request(
      {
        port: server.address().port, path: '/login', method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          'Content-Length': Buffer.byteLength(body)
        }
      },
      (res) => { res.resume(); resolve({ status: res.statusCode, location: res.headers.location }); }
    );
    r.write(body);
    r.end();
  });
}

test('open redirect : une URL externe dans next est ignorée (-> /)', async () => {
  const s = app.listen(0);
  const r = await login(s, 'https://evil.example/phish');
  assert.strictEqual(r.status, 302);
  assert.strictEqual(r.location, '/', 'ne doit jamais rediriger vers un site externe');
  s.close();
});

test('open redirect : un chemin interne (/account) est conservé', async () => {
  const s = app.listen(0);
  const r = await login(s, '/account');
  assert.strictEqual(r.location, '/account', 'une destination interne reste autorisée');
  s.close();
});
