// devsecshop/tests/cors.test.js
// Abuse-case (TP7) : l'API ne doit pas refléter une origine tierce (ni Allow-Origin:*)
// avec Allow-Credentials. Passe sur le code corrigé, échoue sur le code vulnérable.
'use strict';
const test = require('node:test');
const assert = require('node:assert');
const http = require('node:http');
const app = require('../src/app');

function req(server, origin) {
  return new Promise((resolve) => {
    const r = http.request(
      { port: server.address().port, path: '/api/v1/users/1', method: 'GET', headers: { Origin: origin } },
      (res) => { res.resume(); resolve(res.headers); }
    );
    r.end();
  });
}

test('CORS : une origine tierce n\'est pas reflétée dans Access-Control-Allow-Origin', async () => {
  const s = app.listen(0);
  const h = await req(s, 'https://evil.example');
  assert.notStrictEqual(h['access-control-allow-origin'], 'https://evil.example',
    'ne jamais refléter une origine arbitraire');
  assert.notStrictEqual(h['access-control-allow-origin'], '*',
    'jamais Allow-Origin:* (surtout avec credentials)');
  s.close();
});
