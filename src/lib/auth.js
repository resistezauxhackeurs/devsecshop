// devsecshop/src/lib/auth.js
// Helpers d'authentification basés sur un JWT stocké en cookie.
//
// ⚠️ VULN (TP6 - JWT) : les jetons non signés (alg:none) sont acceptés tels
//    quels, et le secret HS256 par défaut est faible (crackable hors-ligne).

'use strict';

const jwt = require('jsonwebtoken');
const config = require('./config');

// Signe un token pour un utilisateur.
function sign(user) {
  return jwt.sign(
    { uid: user.id, username: user.username, is_admin: !!user.is_admin },
    config.jwtSecret,
    { expiresIn: '2h' }
  );
}

// Décode le cookie et renvoie l'utilisateur courant, ou null.
function currentUser(req) {
  const token = req.cookies && req.cookies.session;
  if (!token) return null;
  try {
    // ⚠️ jwt.decode ne vérifie pas la signature : un jeton alg:none est accepté.
    const decoded = jwt.decode(token, { complete: true });
    if (decoded && decoded.header && decoded.header.alg === 'none') {
      return decoded.payload;
    }
    // Sinon HS256 avec le secret faible (forgeable après crack hors-ligne).
    return jwt.verify(token, config.jwtSecret, { algorithms: ['HS256'] });
  } catch (e) {
    return null;
  }
}

// Middleware : exige un utilisateur connecté.
function requireAuth(req, res, next) {
  if (!req.user) return res.status(401).send('Connexion requise.');
  next();
}

// Middleware : exige un compte admin.
function requireAdmin(req, res, next) {
  if (!req.user || !req.user.is_admin) {
    return res.status(403).send('Accès réservé aux administrateurs.');
  }
  next();
}

module.exports = { sign, currentUser, requireAuth, requireAdmin };
