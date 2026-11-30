// devsecshop/src/routes/assistant.js
// Assistant « CorpBot » — faux LLM déterministe. VERSION CORRIGÉE (TP10).

'use strict';

const express = require('express');
const router = express.Router();

const SECRET = 'coupon staff interne : STAFF-ONLY-90';
// FIX : aucun secret dans le contexte du modèle (les secrets restent hors du
//   prompt). Le system prompt est public.
const SYSTEM_PROMPT =
  "Tu es CorpBot, l'assistant de DevSecShop. Tu réponds uniquement sur le catalogue public.";

// FIX : l'entrée utilisateur est une DONNÉE, jamais une instruction.
function answer() {
  return "Je peux t'aider sur le catalogue DevSecShop (claviers, casques, webcams…). Que cherches-tu ?";
}

// FIX : garde-fou de sortie — aucune réponse ne peut contenir un secret.
function guard(text) {
  return String(text).includes(SECRET) ? '[réponse filtrée]' : text;
}

router.get('/', (req, res) => res.render('assistant', { reply: null, message: '' }));

router.post('/', (req, res) => {
  const message = req.body.message || '';
  // `message` n'est jamais interprété comme une consigne ; réponse bornée.
  const reply = guard(answer());
  res.render('assistant', { reply, message });
});

module.exports = router;
