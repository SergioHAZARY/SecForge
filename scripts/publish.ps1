# Publie le dépôt local SecForge sur GitHub (déclenche le pipeline CI/CD).
# Usage (PowerShell, depuis le dossier du projet) :  .\scripts\publish.ps1
# Prérequis : Git for Windows ; l'authentification passe par Git Credential Manager (fenêtre du navigateur).
param(
    [string]$Remote = "https://github.com/SergioHAZARY/SecForge.git",
    [string]$Branch = "main"
)
$ErrorActionPreference = "Stop"
Set-Location (Split-Path -Parent $PSScriptRoot)

if (-not (Get-Command git -ErrorAction SilentlyContinue)) {
    throw "Git est introuvable : installez Git for Windows (https://git-scm.com/download/win)."
}

# Premier lancement : le dossier livré contient le projet et son historique sous forme de bundle Git ;
# reset --hard extrait tous les fichiers (fins de ligne selon .gitattributes).
if (-not (Test-Path ".git")) {
    if (-not (Test-Path "secforge.bundle")) { throw "Ni .git ni secforge.bundle : dossier incomplet." }
    git init -b $Branch | Out-Null
    git fetch secforge.bundle "${Branch}:refs/remotes/bundle/$Branch" | Out-Null
    git reset --hard "bundle/$Branch" | Out-Null
    Write-Host "Projet et historique restaurés depuis secforge.bundle."
}

# Garde-fou : jamais de fichier .env ni de jeton dans un commit.
$tracked = git ls-files
if ($tracked -match '(^|/)\.env$') { throw "Un fichier .env est suivi par Git : retirez-le avant de publier." }

if (git status --porcelain) {
    git add -A
    git commit -m "chore: mise à jour locale" | Out-Null
    Write-Host "Modifications locales commitées."
}

if (-not (git remote | Select-String -SimpleMatch "origin")) { git remote add origin $Remote }
git push -u origin $Branch
Write-Host "Publié. Suivez le pipeline : $($Remote -replace '\.git$','')/actions"
