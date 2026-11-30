// devsecshop/src/lib/auth.js
// Helpers d'authentification basés sur un JWT stocké en cookie.
// VERSION CORRIGÉE (TP6) : algorithme épinglé, aucun jeton non signé accepté.

'use strict';

const jwt = require('jsonwebtoken');
const config = require('./config');

// Signe un token pour un utilisateur.
function sign(user) {
  return jwt.sign(
    { uid: user.id, username: user.username, is_admin: !!user.is_admin },
    config.jwtSecret,
    { algorithm: 'HS256', expiresIn: '2h' }
  );
}

// Décode le cookie et renvoie l'utilisateur courant, ou null.
function currentUser(req) {
  const token = req.cookies && req.cookies.session;
  if (!token) return null;
  try {
    // FIX JWT : vérification stricte — algorithme épinglé HS256, la signature
    // est toujours contrôlée (les jetons alg:none sont rejetés).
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
