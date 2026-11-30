// devsecshop/src/routes/account.js
// Espace client — VERSION TP5 (désérialisation corrigée).
//
// FIX désérialisation : les préférences sont encodées/décodées en JSON pur.
//   node-serialize est supprimé (format maison qui exécute du code à la lecture).
//
// FIX TP8 (Niveau 3) :
//   - IDOR : /orders/:id filtre sur user_id.
//   - Mass assignment + prototype pollution : plus de merge du body ; seul
//     le champ email est mis à jour, is_admin n'est jamais pris du client.

'use strict';

const express = require('express');
const router = express.Router();
const { db } = require('../lib/db');
const { requireAuth } = require('../lib/auth');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const AVATAR_DIR = path.join(__dirname, '..', '..', 'public', 'avatars');
const { issueToken, verify } = require('../lib/csrf');

router.get('/orders', requireAuth, (req, res) => {
  const orders = db.prepare('SELECT * FROM orders WHERE user_id = ? ORDER BY id DESC').all(req.user.uid);
  res.render('orders', { orders });
});

// FIX IDOR : on filtre sur l'utilisateur courant.
router.get('/orders/:id', requireAuth, (req, res) => {
  const order = db.prepare('SELECT * FROM orders WHERE id = ? AND user_id = ?').get(req.params.id, req.user.uid);
  if (!order) return res.status(404).send('Commande introuvable.');
  res.render('order-detail', { order });
});

router.get('/profile', requireAuth, (req, res) => {
  const u = db.prepare('SELECT id, username, email, is_admin FROM users WHERE id = ?').get(req.user.uid);
  const csrfToken = issueToken(req, res);
  res.render('profile', { profile: u, saved: false, csrfToken });
});

// FIX mass assignment : liste blanche explicite ; is_admin jamais pris du body.
// FIX CSRF : jeton anti-CSRF obligatoire sur cette action qui modifie l'état.
router.post('/profile', requireAuth, (req, res) => {
  if (!verify(req)) return res.status(403).send('Jeton CSRF invalide ou manquant.');
  const u = db.prepare('SELECT id, username, email, is_admin FROM users WHERE id = ?').get(req.user.uid);
  const email = typeof req.body.email === 'string' ? req.body.email : u.email;
  db.prepare('UPDATE users SET email = ? WHERE id = ?').run(email, u.id);
  const updated = db.prepare('SELECT id, username, email, is_admin FROM users WHERE id = ?').get(u.id);
  const csrfToken = issueToken(req, res);
  res.render('profile', { profile: updated, saved: true, csrfToken });
});

// Préférences — FIX : JSON pur, aucune exécution de code à la lecture.
router.post('/prefs', requireAuth, (req, res) => {
  const prefs = { theme: req.body.theme || 'light', lang: req.body.lang || 'fr' };
  const encoded = Buffer.from(JSON.stringify(prefs)).toString('base64');
  res.cookie('prefs', encoded);
  res.redirect('/account/profile');
});

router.get('/prefs', requireAuth, (req, res) => {
  const raw = req.cookies.prefs;
  if (!raw) return res.json({ theme: 'light', lang: 'fr' });
  try {
    // FIX : JSON.parse ne construit que des données, jamais de fonctions.
    const prefs = JSON.parse(Buffer.from(raw, 'base64').toString('utf8'));
    // On ne renvoie que des champs connus (défense en profondeur).
    res.json({ theme: String(prefs.theme || 'light'), lang: String(prefs.lang || 'fr') });
  } catch (e) {
    res.status(400).json({ error: 'Préférences illisibles.' });
  }
});

// Upload d'avatar : enregistre une IMAGE dans public/avatars.
// FIX : extension en liste blanche + signature de contenu (magic bytes) + nom
//   régénéré (plus de path traversal).
router.post('/avatar', requireAuth, (req, res) => {
  const { filename, data } = req.body;
  if (!filename || !data) {
    return res.status(400).json({ ok: false, error: 'filename et data (base64) requis.' });
  }
  const ext = path.extname(String(filename)).toLowerCase();
  if (!['.png', '.jpg', '.jpeg', '.gif'].includes(ext)) {
    return res.status(400).json({ ok: false, error: 'Type de fichier non autorisé.' });
  }
  const buf = Buffer.from(data, 'base64');
  const isPng = buf.slice(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]));
  const isJpg = buf[0] === 0xff && buf[1] === 0xd8;
  const isGif = buf.slice(0, 3).toString('ascii') === 'GIF';
  if (!isPng && !isJpg && !isGif) {
    return res.status(400).json({ ok: false, error: 'Contenu non reconnu comme image.' });
  }
  const safeName = crypto.randomBytes(8).toString('hex') + ext;
  fs.mkdirSync(AVATAR_DIR, { recursive: true });
  fs.writeFileSync(path.join(AVATAR_DIR, safeName), buf);
  res.json({ ok: true, url: '/avatars/' + safeName });
});

module.exports = router;
