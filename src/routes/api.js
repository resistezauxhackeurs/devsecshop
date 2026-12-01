// devsecshop/src/routes/api.js
// LAB VOLONTAIREMENT VULNÉRABLE - ne pas corriger, ne pas réutiliser en production.
//
// API REST interne v1 — ajoutée « vite fait » par l'équipe mobile (TP7).
//
// ⚠️ VULN (TP7 - API1 BOLA)   : GET/PATCH /api/v1/users/:id ne vérifient pas que
//    l'objet appartient à l'appelant -> lecture/écriture sur n'importe quel compte.
// ⚠️ VULN (TP7 - API3 exposition de données) : l'objet utilisateur complet est
//    renvoyé tel quel (hash de mot de passe, is_admin, email).
// ⚠️ VULN (TP7 - API6 mass assignment) : PATCH fusionne le corps JSON sans liste
//    blanche -> is_admin (entre autres) modifiable par l'utilisateur lui-même.
// ⚠️ VULN (TP7 - API5 BFLA)   : GET /api/v1/admin/overview n'exige que requireAuth
//    (pas requireAdmin) -> fonction d'administration ouverte à tout compte connecté.
// ⚠️ VULN (TP7 - IDOR vertical) : POST /api/v1/users/:id/session émet un jeton de
//    session pour l'id demandé sans contrôle de propriété -> demander l'id d'un
//    admin renvoie une session admin (usage des droits d'un compte plus privilégié).
// ⚠️ VULN (TP7 - API8 CORS) : l'origine de la requête est reflétée dans
//    Access-Control-Allow-Origin avec Allow-Credentials:true -> n'importe quel
//    site peut lire les réponses authentifiées de l'API dans le navigateur de la victime.

'use strict';

const express = require('express');
const router = express.Router();
const { db } = require('../lib/db');
const { requireAuth, sign } = require('../lib/auth');

// ⚠️ CORS permissif (API8) : on reflète l'Origin de l'appelant et on autorise les
//    credentials -> politique « tout le monde peut lire, cookie compris ».
router.use((req, res, next) => {
  res.set('Access-Control-Allow-Origin', req.headers.origin || '*');
  res.set('Access-Control-Allow-Credentials', 'true');
  next();
});

// GET /api/v1/users/:id — fiche utilisateur.
// ⚠️ BOLA (API1) : aucun contrôle de propriété sur :id.
// ⚠️ Exposition de données (API3) : l'objet complet est sérialisé tel quel.
router.get('/users/:id', requireAuth, (req, res) => {
  const user = db.prepare('SELECT * FROM users WHERE id = ?').get(req.params.id);
  if (!user) return res.status(404).json({ error: 'Utilisateur introuvable.' });
  res.json(user); // password (hash MD5), is_admin, email… tout part au client.
});

// PATCH /api/v1/users/:id — mise à jour de la fiche.
// ⚠️ Mass assignment (API6) : tout le corps JSON est fusionné dans l'objet.
// ⚠️ BOLA en écriture (API1) : aucun contrôle de propriété sur :id.
router.patch('/users/:id', requireAuth, (req, res) => {
  const user = db.prepare('SELECT * FROM users WHERE id = ?').get(req.params.id);
  if (!user) return res.status(404).json({ error: 'Utilisateur introuvable.' });

  const merged = Object.assign({}, user, req.body); // is_admin passe si présent.
  db.prepare('UPDATE users SET email = ?, is_admin = ? WHERE id = ?')
    .run(merged.email, merged.is_admin ? 1 : 0, user.id);

  const updated = db.prepare('SELECT * FROM users WHERE id = ?').get(user.id);
  res.json(updated);
});

// GET /api/v1/admin/overview — tableau de bord interne (comptes + chiffre d'affaires).
// ⚠️ BFLA (API5) : devrait exiger requireAdmin ; n'exige que requireAuth.
router.get('/admin/overview', requireAuth, (req, res) => {
  const users = db.prepare('SELECT id, username, email, is_admin FROM users').all();
  const revenue = db
    .prepare('SELECT COALESCE(SUM(total_cents), 0) AS total FROM orders')
    .get().total;
  res.json({ users, orders_revenue_cents: revenue });
});

// POST /api/v1/users/:id/session — « reprendre ma session sur un autre appareil ».
// Pensé pour que l'utilisateur réémette SON propre jeton ; livré sans contrôle.
// ⚠️ IDOR vertical (API1 -> escalade de privilèges) : :id n'est pas comparé à
//    l'appelant -> POST /api/v1/users/1/session (admin) renvoie une session admin,
//    réutilisable comme cookie `session=` pour atteindre les fonctions d'admin.
router.post('/users/:id/session', requireAuth, (req, res) => {
  const user = db.prepare('SELECT * FROM users WHERE id = ?').get(req.params.id);
  if (!user) return res.status(404).json({ error: 'Utilisateur introuvable.' });
  const token = sign(user); // jeton émis pour N'IMPORTE quel compte, admin compris.
  res.json({ token, user_id: user.id, is_admin: !!user.is_admin });
});

module.exports = router;
