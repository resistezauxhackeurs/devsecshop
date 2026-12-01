// devsecshop/src/routes/api.js
// API REST interne v1 — version CORRIGÉE (TP7).
//
// Corrections :
// - BOLA (API1)        : contrôle de propriété sur :id (propriétaire ou admin).
// - Exposition (API3)  : seuls les champs publics sont renvoyés (DTO publicUser).
// - Mass assignment(API6): liste blanche des champs modifiables (email seul).
// - BFLA (API5)        : la route d'administration exige requireAdmin.
// - IDOR vertical      : la réémission de session est limitée à son propre compte.
// - CORS (API8)        : origines en liste blanche, jamais de reflet arbitraire.

'use strict';

const express = require('express');
const router = express.Router();
const { db } = require('../lib/db');
const { requireAuth, requireAdmin, sign } = require('../lib/auth');

// CORS corrigé (API8) : on ne reflète jamais une origine arbitraire. Seules des
// origines explicitement autorisées reçoivent les en-têtes CORS (ici aucune par
// défaut : l'API est consommée en même origine). Jamais Allow-Origin:* + credentials.
const ALLOWED_ORIGINS = new Set([]); // ex. 'https://app.devsecshop.test'
router.use((req, res, next) => {
  const origin = req.headers.origin;
  if (origin && ALLOWED_ORIGINS.has(origin)) {
    res.set('Access-Control-Allow-Origin', origin);
    res.set('Access-Control-Allow-Credentials', 'true');
    res.set('Vary', 'Origin');
  }
  next();
});

// Projection publique : jamais password, jamais is_admin.
function publicUser(u) {
  return { id: u.id, username: u.username, email: u.email };
}

// GET /api/v1/users/:id — propriétaire (ou admin) uniquement, champs publics.
router.get('/users/:id', requireAuth, (req, res) => {
  const id = Number(req.params.id);
  if (id !== req.user.uid && !req.user.is_admin) {
    return res.status(403).json({ error: 'Accès refusé.' });
  }
  const user = db.prepare('SELECT id, username, email FROM users WHERE id = ?').get(id);
  if (!user) return res.status(404).json({ error: 'Utilisateur introuvable.' });
  res.json(publicUser(user));
});

// PATCH /api/v1/users/:id — propriétaire uniquement, liste blanche de champs.
router.patch('/users/:id', requireAuth, (req, res) => {
  const id = Number(req.params.id);
  if (id !== req.user.uid && !req.user.is_admin) {
    return res.status(403).json({ error: 'Accès refusé.' });
  }
  const user = db.prepare('SELECT id, username, email FROM users WHERE id = ?').get(id);
  if (!user) return res.status(404).json({ error: 'Utilisateur introuvable.' });

  // Seul email est modifiable via cette route ; is_admin et les autres champs
  // du corps JSON sont ignorés (pas de mass assignment).
  const email = typeof req.body.email === 'string' ? req.body.email : user.email;
  db.prepare('UPDATE users SET email = ? WHERE id = ?').run(email, id);

  const updated = db.prepare('SELECT id, username, email FROM users WHERE id = ?').get(id);
  res.json(publicUser(updated));
});

// GET /api/v1/admin/overview — réservé aux administrateurs (BFLA corrigé).
router.get('/admin/overview', requireAdmin, (req, res) => {
  const users = db.prepare('SELECT id, username, email, is_admin FROM users').all();
  const revenue = db
    .prepare('SELECT COALESCE(SUM(total_cents), 0) AS total FROM orders')
    .get().total;
  res.json({ users, orders_revenue_cents: revenue });
});

// POST /api/v1/users/:id/session — réémission de SA PROPRE session uniquement.
// Contrôle de propriété : on ne peut pas minter la session d'un autre compte,
// donc pas d'escalade verticale vers un admin via son id.
router.post('/users/:id/session', requireAuth, (req, res) => {
  if (Number(req.params.id) !== Number(req.user.uid)) {
    return res.status(403).json({ error: 'Réémission limitée à votre propre compte.' });
  }
  const user = db.prepare('SELECT id, username, is_admin FROM users WHERE id = ?').get(req.user.uid);
  if (!user) return res.status(404).json({ error: 'Utilisateur introuvable.' });
  res.json({ token: sign(user), user_id: user.id });
});

module.exports = router;
