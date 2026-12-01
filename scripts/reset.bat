@echo off
REM devsecshop/scripts/reset.bat
REM Remet le lab dans son etat initial (entre deux groupes de formation).
REM Detruit conteneurs + volumes, reconstruit l'image et relance.
cd /d "%~dp0.."

echo [reset] arret + suppression des conteneurs et volumes...
docker compose down -v --remove-orphans

echo [reset] reconstruction de l'image et demarrage...
docker compose up --build -d

echo [reset] termine - lab vierge sur http://localhost:3000
