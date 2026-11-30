// devsecshop/tests/xss-csrf.test.js
// Abuse-cases côté client (TP9) : XSS stockée, XSS réfléchie, CSRF.
// Ces tests PASSENT sur le code corrigé et ÉCHOUENT sur le code vulnérable.
'use strict';
const test = require('node:test');
const assert = require('node:assert');
const http = require('node:http');
const app = require('../src/app');
const { sign } = require('../src/lib/auth');

const alice = 'session=' + sign({ id: 2, username: 'alice', is_admin: 0 });

function request(server, method, path, { cookie, body } = {}) {
  const data = body != null ? new URLSearchParams(body).toString() : null;
  const headers = {};
  if (cookie) headers.Cookie = cookie;
  if (data) {
    headers['Content-Type'] = 'application/x-www-form-urlencoded';
    headers['Content-Length'] = Buffer.byteLength(data);
  }
  return new Promise((resolve) => {
    const r = http.request(
      { port: server.address().port, path, method, headers },
      (res) => {
        let b = '';
        res.on('data', (c) => (b += c));
        res.on('end', () =>
          resolve({ status: res.statusCode, body: b, headers: res.headers })
        );
      }
    );
    if (data) r.write(data);
    r.end();
  });
}

const PAYLOAD = '<script>alert(1)</script>';

test('XSS stockée : l\'avis est échappé à l\'affichage', async () => {
  const s = app.listen(0);
  await request(s, 'POST', '/products/1/reviews', { body: { author: 'x', body: PAYLOAD } });
  const page = await request(s, 'GET', '/products/1');
  assert.ok(!page.body.includes(PAYLOAD), 'le <script> brut ne doit pas apparaître');
  assert.ok(page.body.includes('&lt;script&gt;'), 'la charge doit être échappée');
  s.close();
});

test('XSS réfléchie : le terme de recherche est échappé', async () => {
  const s = app.listen(0);
  const r = await request(s, 'GET', '/products/search?q=' + encodeURIComponent(PAYLOAD));
  assert.ok(!r.body.includes(PAYLOAD), 'le <script> brut ne doit pas apparaître');
  s.close();
});

test('CSRF : POST profil sans jeton est refusé, avec jeton accepté', async () => {
  const s = app.listen(0);
  // GET profil -> pose le cookie csrf
  const get = await request(s, 'GET', '/account/profile', { cookie: alice });
  const setCookie = (get.headers['set-cookie'] || []).find((c) => c.startsWith('csrf='));
  assert.ok(setCookie, 'un cookie csrf doit être posé');
  const token = setCookie.split(';')[0].split('=')[1];

  const sansToken = await request(s, 'POST', '/account/profile', {
    cookie: alice, body: { email: 'csrf@evil.test' }
  });
  assert.strictEqual(sansToken.status, 403, 'sans jeton -> refusé');

  const avecToken = await request(s, 'POST', '/account/profile', {
    cookie: alice + '; csrf=' + token, body: { email: 'ok@me.test', _csrf: token }
  });
  assert.strictEqual(avecToken.status, 200, 'avec jeton valide -> accepté');
  s.close();
});

test('Cookie de session : attribut SameSite présent', async () => {
  const s = app.listen(0);
  const r = await request(s, 'POST', '/login', { body: { username: 'alice', password: 'password' } });
  const session = (r.headers['set-cookie'] || []).find((c) => c.startsWith('session='));
  assert.ok(session && /SameSite/i.test(session), 'le cookie session doit porter SameSite');
  s.close();
});
