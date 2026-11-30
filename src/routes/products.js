// devsecshop/src/routes/products.js
// Catalogue : recherche et détail produit.
//
// ⚠️ VULN (TP3 - SQLi) : la recherche concatène le terme `q` dans le LIKE.
//    Seconde surface d'injection, utile pour l'UNION-based (exfiltrer users).
// ⚠️ VULN (TP9 - XSS stockée) : POST /products/:id/reviews stocke l'avis tel quel ;
//    il est rendu sans échappement (<%- %>) sur la fiche produit.

'use strict';

const express = require('express');
const router = express.Router();
const { db } = require('../lib/db');

// Recherche produit : /products/search?q=...
router.get('/search', (req, res) => {
  const q = req.query.q || '';

  // ⚠️ SQLi : le terme de recherche est concaténé sans échappement.
  const sql = "SELECT * FROM products WHERE name LIKE '%" + q + "%'";

  let products = [];
  let error = null;
  try {
    products = db.prepare(sql).all();
  } catch (e) {
    error = e.message;
  }
  res.render('search', { products, q, error });
});

// Détail produit (+ avis clients) : /products/:id
router.get('/:id', (req, res) => {
  const product = db.prepare('SELECT * FROM products WHERE id = ?').get(req.params.id);
  if (!product) return res.status(404).send('Produit introuvable.');
  const reviews = db
    .prepare('SELECT * FROM reviews WHERE product_id = ? ORDER BY id DESC')
    .all(product.id);
  res.render('product', { product, reviews });
});

// Publier un avis : /products/:id/reviews
// ⚠️ XSS stockée : le corps de l'avis est stocké sans assainissement et rendu
//    sans échappement sur la fiche produit.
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
