// devsecshop/src/routes/account.js
// Espace client : commandes, profil, préférences.
//
// ⚠️ VULN (Niveau 3 - IDOR) : GET /account/orders/:id ne vérifie pas que la
//    commande appartient à l'utilisateur connecté.
// ⚠️ VULN (Niveau 3 - Mass assignment / Bonus prototype pollution) :
//    la mise à jour de profil fusionne req.body dans l'objet via lodash.merge,
//    ce qui permet d'injecter is_admin, et __proto__ (lodash 4.17.4 vulnérable).
// ⚠️ VULN (TP5 - Désérialisation) : les préférences sont restaurées depuis un
//    cookie via node-serialize.unserialize() -> RCE avec payload _$$ND_FUNC$$_.
// ⚠️ VULN (TP8 - Upload) : POST /account/avatar écrit un fichier fourni par le
//    client sans valider le nom (path traversal) ni le type/contenu (SVG/HTML
//    servi depuis /avatars -> XSS stockée).
// ⚠️ VULN (TP5 - SSTI) : POST /account/greeting/preview compile l'entrée comme
//    un template EJS -> exécution de code serveur (SSTI, RCE).
// ⚠️ VULN (TP8 - race condition / TOCTOU) : POST /account/welcome-bonus vérifie
//    puis écrit avec une fenêtre async entre les deux -> réclamé plusieurs fois
//    en parallèle (double-dépense).

'use strict';

const express = require('express');
const fs = require('fs');
const path = require('path');
const serialize = require('node-serialize');
const ejs = require('ejs');
const _ = require('lodash');
const router = express.Router();
const { db } = require('../lib/db');
const { requireAuth } = require('../lib/auth');

const AVATAR_DIR = path.join(__dirname, '..', '..', 'public', 'avatars');

// Liste des commandes de l'utilisateur courant.
router.get('/orders', requireAuth, (req, res) => {
  const orders = db.prepare('SELECT * FROM orders WHERE user_id = ? ORDER BY id DESC').all(req.user.uid);
  res.render('orders', { orders });
});

// ⚠️ IDOR : on charge la commande par id sans filtrer sur user_id.
router.get('/orders/:id', requireAuth, (req, res) => {
  const order = db.prepare('SELECT * FROM orders WHERE id = ?').get(req.params.id);
  if (!order) return res.status(404).send('Commande introuvable.');
  res.render('order-detail', { order });
});

// Profil : affichage.
router.get('/profile', requireAuth, (req, res) => {
  const u = db.prepare('SELECT id, username, email, is_admin FROM users WHERE id = ?').get(req.user.uid);
  res.render('profile', { profile: u, saved: false });
});

// Profil : mise à jour.
router.post('/profile', requireAuth, (req, res) => {
  const u = db.prepare('SELECT id, username, email, is_admin FROM users WHERE id = ?').get(req.user.uid);

  // ⚠️ Mass assignment + prototype pollution : on fusionne tout le body.
  const merged = {};
  _.merge(merged, u, req.body);

  db.prepare('UPDATE users SET email = ?, is_admin = ? WHERE id = ?')
    .run(merged.email, merged.is_admin ? 1 : 0, u.id);

  const updated = db.prepare('SELECT id, username, email, is_admin FROM users WHERE id = ?').get(u.id);
  res.render('profile', { profile: updated, saved: true });
});

// Préférences d'affichage, encodées dans un cookie "prefs".
router.post('/prefs', requireAuth, (req, res) => {
  const prefs = { theme: req.body.theme || 'light', lang: req.body.lang || 'fr' };
  // Sérialisation avec node-serialize (format maison).
  const encoded = Buffer.from(serialize.serialize(prefs)).toString('base64');
  res.cookie('prefs', encoded);
  res.redirect('/account/profile');
});

// Aperçu d'un message d'accueil personnalisable (ex. « Bonjour <%= user.username %> »).
// ⚠️ SSTI : l'entrée utilisateur est compilée comme un template EJS. Payload de
//    preuve : <%= 7*7 %> (=49), puis RCE via process.mainModule.require(...).
router.post('/greeting/preview', requireAuth, (req, res) => {
  const tpl = req.body.greeting || 'Bonjour <%= user.username %> !';
  res.send(ejs.render(tpl, { user: req.user }));
});

// Réclamer le bonus de bienvenue (une seule fois par compte).
// ⚠️ Race condition (TOCTOU) : on vérifie l'absence de réclamation, PUIS on écrit,
//    avec une opération asynchrone entre les deux. Des requêtes concurrentes
//    passent toutes le test avant la première écriture -> bonus réclamé N fois.
router.post('/welcome-bonus', requireAuth, async (req, res) => {
  const uid = req.user.uid;
  const already = db.prepare('SELECT 1 FROM bonus_claims WHERE user_id = ?').get(uid);
  if (already) return res.json({ granted: false, reason: 'déjà réclamé' });
  await new Promise((r) => setTimeout(r, 15)); // fenêtre TOCTOU (vérif. anti-fraude fictive)
  db.prepare('INSERT INTO bonus_claims (user_id) VALUES (?)').run(uid);
  res.json({ granted: true });
});

// Lecture des préférences : désérialisation du cookie.
router.get('/prefs', requireAuth, (req, res) => {
  const raw = req.cookies.prefs;
  if (!raw) return res.json({ theme: 'light', lang: 'fr' });
  // ⚠️ Désérialisation non fiable -> RCE si le cookie contient _$$ND_FUNC$$_.
  const prefs = serialize.unserialize(Buffer.from(raw, 'base64').toString('utf8'));
  res.json(prefs);
});

// Upload d'avatar : enregistre un fichier dans public/avatars (servi en statique).
// ⚠️ Upload non restreint : le nom est utilisé tel quel (path traversal) et le
//    contenu n'est pas validé (un .svg/.html servi depuis /avatars exécute du JS).
router.post('/avatar', requireAuth, (req, res) => {
  const { filename, data } = req.body;
  if (!filename || !data) {
    return res.status(400).json({ ok: false, error: 'filename et data (base64) requis.' });
  }
  fs.mkdirSync(AVATAR_DIR, { recursive: true });
  fs.writeFileSync(path.join(AVATAR_DIR, filename), Buffer.from(data, 'base64'));
  res.json({ ok: true, url: '/avatars/' + filename });
});

module.exports = router;
