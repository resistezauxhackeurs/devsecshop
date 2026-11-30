// devsecshop/tests/api.test.js
// Abuse-cases API (TP7) : BOLA, exposition de données, mass assignment, BFLA.
// Ces tests PASSENT sur le code corrigé et ÉCHOUENT sur le code vulnérable.
'use strict';
const test = require('node:test');
const assert = require('node:assert');
const http = require('node:http');
const app = require('../src/app');
const { sign } = require('../src/lib/auth');
const { db } = require('../src/lib/db');

const alice = 'session=' + sign({ id: 2, username: 'alice', is_admin: 0 });
const admin = 'session=' + sign({ id: 1, username: 'admin', is_admin: 1 });

function req(server, method, path, cookie, json) {
  const data = json ? JSON.stringify(json) : null;
  const headers = { Cookie: cookie };
  if (data) {
    headers['Content-Type'] = 'application/json';
    headers['Content-Length'] = Buffer.byteLength(data);
  }
  return new Promise((resolve) => {
    const r = http.request(
      { port: server.address().port, path, method, headers },
      (res) => {
        let b = '';
        res.on('data', (c) => (b += c));
        res.on('end', () => {
          let parsed = null;
          try { parsed = JSON.parse(b); } catch (e) { /* non-JSON */ }
          resolve({ status: res.statusCode, body: b, json: parsed });
        });
      }
    );
    if (data) r.write(data);
    r.end();
  });
}

test('API1 BOLA : un user ne peut pas lire la fiche d\'un autre', async () => {
  const s = app.listen(0);
  const r = await req(s, 'GET', '/api/v1/users/1', alice); // alice lit l'admin
  assert.strictEqual(r.status, 403, 'lecture croisée doit être refusée');
  s.close();
});

test('API3 exposition : aucune donnée sensible renvoyée', async () => {
  const s = app.listen(0);
  const r = await req(s, 'GET', '/api/v1/users/2', alice); // alice lit sa propre fiche
  assert.strictEqual(r.status, 200);
  assert.ok(r.json && r.json.password === undefined, 'pas de hash de mot de passe');
  assert.ok(r.json.is_admin === undefined, 'pas de is_admin exposé');
  s.close();
});

test('API6 mass assignment : is_admin non modifiable via l\'API', async () => {
  const s = app.listen(0);
  await req(s, 'PATCH', '/api/v1/users/2', alice, { email: 'alice@new.test', is_admin: true });
  const row = db.prepare('SELECT is_admin FROM users WHERE id = 2').get();
  assert.strictEqual(row.is_admin, 0, 'alice ne doit pas devenir admin');
  s.close();
});

test('API5 BFLA : la fonction admin refuse un compte standard', async () => {
  const s = app.listen(0);
  const r = await req(s, 'GET', '/api/v1/admin/overview', alice);
  assert.strictEqual(r.status, 403, 'overview réservé aux admins');
  const ok = await req(s, 'GET', '/api/v1/admin/overview', admin);
  assert.strictEqual(ok.status, 200, 'un admin y accède');
  s.close();
});

test('IDOR vertical : impossible de minter la session d\'un compte plus privilégié', async () => {
  const s = app.listen(0);
  // alice (id 2) demande un jeton de session pour l'admin (id 1) -> refus.
  const r = await req(s, 'POST', '/api/v1/users/1/session', alice);
  assert.strictEqual(r.status, 403, 'réémettre la session d\'un autre compte doit être refusé');
  // alice peut réémettre SA propre session.
  const ok = await req(s, 'POST', '/api/v1/users/2/session', alice);
  assert.strictEqual(ok.status, 200, 'réémission de sa propre session autorisée');
  assert.ok(ok.json && typeof ok.json.token === 'string', 'un jeton est renvoyé');
  s.close();
});
