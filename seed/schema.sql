-- devsecshop/seed/schema.sql
-- Schéma de la boutique DevSecShop.

CREATE TABLE IF NOT EXISTS users (
  id       INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT UNIQUE NOT NULL,
  -- ⚠️ Mots de passe stockés en MD5 (faible) pour le TP crack/brute force.
  password TEXT NOT NULL,
  email    TEXT,
  is_admin INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS products (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  name        TEXT NOT NULL,
  description TEXT,
  price_cents INTEGER NOT NULL,
  image_url   TEXT,
  stock       INTEGER NOT NULL DEFAULT 100
);

CREATE TABLE IF NOT EXISTS orders (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id    INTEGER NOT NULL,
  -- JSON des lignes de commande (produit, quantité, prix unitaire).
  items_json TEXT NOT NULL,
  total_cents INTEGER NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

-- Avis clients sur les produits (TP9 - XSS stockée).
CREATE TABLE IF NOT EXISTS reviews (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  product_id INTEGER NOT NULL,
  author     TEXT NOT NULL,
  body       TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

-- Réclamations du bonus de bienvenue, une par compte (TP8 - race condition).
-- Pas de contrainte UNIQUE : la limite « une fois » est faite en code (et doit
-- être rendue atomique dans le correctif).
CREATE TABLE IF NOT EXISTS bonus_claims (
  id      INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL
);

-- Mémoire persistante de l'assistant CorpBot (TP10 - memory poisoning).
-- ⚠️ VULN : mémoire GLOBALE (pas de colonne user_id) : n'importe quel visiteur
-- écrit des « notes » qui sont ensuite injectées dans le contexte du modèle
-- pour TOUS les utilisateurs suivants. Le correctif scope la mémoire par compte.
CREATE TABLE IF NOT EXISTS assistant_memory (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  content    TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
