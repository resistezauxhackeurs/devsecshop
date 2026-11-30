// devsecshop/src/routes/products.js
// Catalogue — VERSION CORRIGÉE (TP3 SQLi) ; avis produits (TP9).
// FIX SQLi : la recherche utilise un paramètre lié pour le motif LIKE.
// L'affichage des avis est échappé côté gabarit (product.ejs) à partir du TP9.

'use strict';

const express = require('express');
const router = express.Router();
const { db } = require('../lib/db');

router.get('/search', (req, res) => {
  const q = req.query.q || '';
  // FIX : paramètre lié ; le motif LIKE est construit côté valeur, pas côté SQL.
  const products = db
    .prepare("SELECT * FROM products WHERE name LIKE ?")
    .all('%' + q + '%');
  res.render('search', { products, q, error: null });
});

router.get('/:id', (req, res) => {
  const product = db.prepare('SELECT * FROM products WHERE id = ?').get(req.params.id);
  if (!product) return res.status(404).send('Produit introuvable.');
  const reviews = db
    .prepare('SELECT * FROM reviews WHERE product_id = ? ORDER BY id DESC')
    .all(product.id);
  res.render('product', { product, reviews });
});

router.post('/:id/reviews', (req, res) => {
  const product = db.prepare('SELECT * FROM products WHERE id = ?').get(req.params.id);
  if (!product) return res.status(404).send('Produit introuvable.');
  const author = req.body.author || 'anonyme';
  const body = req.body.body || '';
  db.prepare('INSERT INTO reviews (product_id, author, body) VALUES (?, ?, ?)')
    .run(product.id, author, body);
  res.redirect('/products/' + product.id);
});

module.exports = router;
