// devsecshop/src/lib/csrf.js
// Protection anti-CSRF minimale (double-submit cookie) pour les formulaires qui
// modifient l'état. Associée à SameSite sur le cookie de session (voir auth.js).
'use strict';

const crypto = require('crypto');

// Garantit un cookie csrf et renvoie sa valeur (à injecter en champ caché _csrf).
function issueToken(req, res) {
  let token = req.cookies && req.cookies.csrf;
  if (!token) {
    token = crypto.randomBytes(24).toString('hex');
    res.cookie('csrf', token, { sameSite: 'strict' });
  }
  return token;
}

// Vrai si le champ _csrf du corps correspond au cookie csrf.
function verify(req) {
  const cookie = req.cookies && req.cookies.csrf;
  const sent = req.body && req.body._csrf;
  return Boolean(cookie) && sent === cookie;
}

module.exports = { issueToken, verify };
