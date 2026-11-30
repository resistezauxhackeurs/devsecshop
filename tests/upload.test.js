// devsecshop/tests/upload.test.js
// Abuse-cases upload (TP8) : type non contrôlé (XSS stockée) et path traversal.
// PASSENT sur le code corrigé, ÉCHOUENT sur le code vulnérable.
'use strict';
const test = require('node:test');
const assert = require('node:assert');
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const app = require('../src/app');
const { sign } = require('../src/lib/auth');

const user = 'session=' + sign({ id: 2, username: 'alice', is_admin: 0 });
const PNG = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 0]);

function postJson(server, p, body) {
  const data = JSON.stringify(body);
  return new Promise((resolve) => {
    const req = http.request(
      { port: server.address().port, path: p, method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(data), Cookie: user } },
      (res) => { let b = ''; res.on('data', (c) => (b += c)); res.on('end', () => resolve({ status: res.statusCode, body: b })); }
    );
    req.write(data); req.end();
  });
}

test('upload : un .svg (XSS) est refusé', async () => {
  const s = app.listen(0);
  const r = await postJson(s, '/account/avatar', {
    filename: 'x.svg', data: Buffer.from('<svg onload=alert(1)>').toString('base64')
  });
  assert.strictEqual(r.status, 400, 'un fichier non-image doit être refusé');
  s.close();
});

test('upload : path traversal neutralisé', async () => {
  const s = app.listen(0);
  const marker = path.join(__dirname, '..', 'public', 'pwned_' + Date.now() + '.png');
  await postJson(s, '/account/avatar', {
    filename: '../' + path.basename(marker), data: PNG.toString('base64')
  });
  assert.ok(!fs.existsSync(marker), 'aucun fichier ne doit être écrit hors de public/avatars');
  s.close();
});

test('upload : une vraie image PNG est acceptée', async () => {
  const s = app.listen(0);
  const r = await postJson(s, '/account/avatar', { filename: 'a.png', data: PNG.toString('base64') });
  assert.strictEqual(r.status, 200, 'une image valide est acceptée');
  s.close();
});
