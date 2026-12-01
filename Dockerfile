# devsecshop/Dockerfile
# Image de l'appli DevSecShop.
# NB : volontairement non durcie (tourne en root, image complète) — c'est la
# matière du bonus "sécurité conteneur" du TP capstone (Hadolint/Trivy).
#
# Reproductibilité : version épinglée (pas de tag mouvant `node:20`, qui bouge à
# chaque patch et peut faire disparaître une CVE attendue par le TP). Pour une
# immuabilité totale, remplacer par le digest :
#   docker pull node:20.18.1 && docker inspect --format '{{index .RepoDigests 0}}' node:20.18.1
#   -> FROM node:20.18.1@sha256:<digest>

FROM node:20.18.1

WORKDIR /app

# better-sqlite3 se compile à l'installation ; l'image node:20 complète
# embarque déjà la toolchain nécessaire.
COPY package*.json ./
RUN npm install --omit=dev

COPY . .

ENV PORT=3000
EXPOSE 3000

CMD ["node", "src/app.js"]
