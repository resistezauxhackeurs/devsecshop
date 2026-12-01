#!/usr/bin/env sh
# devsecshop/scripts/reset.sh
# Remet le lab dans son état initial (ex. entre deux groupes de formation).
# Détruit conteneurs + volumes, reconstruit l'image et relance proprement.
# La base SQLite (/tmp dans le conteneur) est recréée et re-seedée au démarrage.
set -e
cd "$(dirname "$0")/.."

echo "[reset] arrêt + suppression des conteneurs et volumes…"
docker compose down -v --remove-orphans

echo "[reset] reconstruction de l'image et démarrage…"
docker compose up --build -d

echo "[reset] terminé — lab vierge sur http://localhost:3000"
