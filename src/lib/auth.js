// devsecshop/src/lib/auth.js
// Helpers d'authentification basés sur un JWT stocké en cookie.
//
// ⚠️ VULN (TP6 - JWT) : vérification volontairement permissive —
//   - alg:none accepté (signature nulle) ;
//   - confusion HS256/RS256 : la clé publique RS est aussi essayée comme secret HMAC ;
//   - kid : charge une clé depuis un fichier nommé par le header (path traversal) ;
//   - les claims (role, sub, is_admin) sont crus sur parole une fois le jeton « validé ».

'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const jwt = require('jsonwebtoken');
const config = require('./config');

const KEYS_DIR = path.join(__dirname, '..', '..', 'seed', 'keys');
const PUBLIC_KEY = fs.readFileSync(path.join(KEYS_DIR, 'jwt-public.pem'), 'utf8');

function b64urlJson(part) {
  return JSON.parse(Buffer.from(part, 'base64url').toString('utf8'));
}

// Signe un token pour un utilisateur (role et sub ajoutés aux claims).
function sign(user) {
  return jwt.sign(
    {
      uid: user.id,
      sub: user.username,
      username: user.username,
      role: user.is_admin ? 'admin' : 'user',
      is_admin: !!user.is_admin
    },
    config.jwtSecret,
    { algorithm: 'HS256', expiresIn: '2h' }
  );
}

// Vérification "maison" du JWT (le dev a recodé son propre verify pour
// "supporter HS256 et RS256"). Volontairement bancale.
function currentUser(req) {
  const token = req.cookies && req.cookies.session;
  if (!token) return null;
  const parts = token.split('.');
  if (parts.length < 2) return null;

  let header, payload;
  try {
    header = b64urlJson(parts[0]);
    payload = b64urlJson(parts[1]);
  } catch (e) {
    return null;
  }

  // ⚠️ alg:none : jeton non signé accepté tel quel.
  if (header.alg === 'none') return payload;

  // Clé par défaut : secret HS faible. ⚠️ kid : nom de fichier non filtré ->
  // path traversal pour choisir la clé de vérification.
  let key = config.jwtSecret;
  if (header.kid) {
    try {
      key = fs.readFileSync(path.join(KEYS_DIR, header.kid), 'utf8');
    } catch (e) {
      /* clé introuvable : on garde le secret par défaut */
    }
  }

  const signingInput = parts[0] + '.' + parts[1];
  const sig = parts[2] || '';

  if (header.alg === 'HS256') {
    // ⚠️ HMAC maison : accepte la clé choisie ET la clé publique RS comme secret
    //    -> confusion HS/RS (on signe en HS256 avec la clé publique).
    const expected = crypto.createHmac('sha256', key).update(signingInput).digest('base64url');
    const expectedPub = crypto.createHmac('sha256', PUBLIC_KEY).update(signingInput).digest('base64url');
    if (sig === expected || sig === expectedPub) return payload;
    return null;
  }
  if (header.alg === 'RS256') {
    try {
      const v = crypto.createVerify('RSA-SHA256');
      v.update(signingInput);
      if (v.verify(PUBLIC_KEY, Buffer.from(sig, 'base64url'))) return payload;
    } catch (e) {
      /* signature invalide */
    }
    return null;
  }
  return null;
}

// Middleware : exige un utilisateur connecté.
function requireAuth(req, res, next) {
  if (!req.user) return res.status(401).send('Connexion requise.');
  next();
}

// Middleware : exige un compte admin.
function requireAdmin(req, res, next) {
  // ⚠️ Confiance aveugle dans les claims : role OU is_admin suffit.
  const u = req.user;
  if (!u || !(u.is_admin || u.role === 'admin')) {
    return res.status(403).send('Accès réservé aux administrateurs.');
  }
  next();
}

module.exports = { sign, currentUser, requireAuth, requireAdmin };
