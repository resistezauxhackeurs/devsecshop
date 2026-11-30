// devsecshop/tests/jwt.test.js
// Abuse-cases JWT (TP6) : alg:none, secret faible, confusion HS/RS, kid traversal.
// PASSENT sur le code corrigé (tout forgé -> refusé), ÉCHOUENT sur le vulnérable.
'use strict';
const test = require('node:test');
const assert = require('node:assert');
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const jwt = require('jsonwebtoken');
const app = require('../src/app');
const { sign } = require('../src/lib/auth');

const PUBKEY = fs.readFileSync(path.join(__dirname, '..', 'seed', 'keys', 'jwt-public.pem'), 'utf8');
const PKG = fs.readFileSync(path.join(__dirname, '..', 'package.json'), 'utf8');
const admin = { uid: 1, sub: 'admin', username: 'admin', role: 'admin', is_admin: true };

function adminStatus(server, token) {
  return new Promise((resolve) => {
    http.get({ port: server.address().port, path: '/admin', headers: { Cookie: 'session=' + token } },
      (res) => { res.resume(); resolve(res.statusCode); });
  });
}

test('alg:none : jeton non signé refusé', async () => {
  const s = app.listen(0);
  const t = jwt.sign(admin, '', { algorithm: 'none' });
  assert.strictEqual(await adminStatus(s, t), 403);
  s.close();
});

test('secret faible : jeton signé avec le secret par défaut refusé', async () => {
  const s = app.listen(0);
  const t = jwt.sign(admin, 'devsecshop-super-secret-2023', { algorithm: 'HS256' });
  assert.strictEqual(await adminStatus(s, t), 403);
  s.close();
});

test('confusion HS/RS : jeton HS256 signé avec la clé publique refusé', async () => {
  const s = app.listen(0);
  const t = jwt.sign(admin, PUBKEY, { algorithm: 'HS256' });
  assert.strictEqual(await adminStatus(s, t), 403);
  s.close();
});

test('kid path traversal : clé choisie par le header refusée', async () => {
  const s = app.listen(0);
  // Attaquant : signe avec le contenu d'un fichier lisible, kid pointant dessus.
  const t = jwt.sign(admin, PKG, { algorithm: 'HS256', keyid: '../../package.json' });
  assert.strictEqual(await adminStatus(s, t), 403);
  s.close();
});

test('jeton légitime : accepté', async () => {
  const s = app.listen(0);
  const ok = sign({ id: 1, username: 'admin', is_admin: 1 });
  assert.strictEqual(await adminStatus(s, ok), 200);
  s.close();
});
