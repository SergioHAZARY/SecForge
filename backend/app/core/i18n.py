"""Messages utilisateur bilingues FR/EN, choisis selon l'en-tête Accept-Language."""

from __future__ import annotations

MESSAGES: dict[str, dict[str, str]] = {
    "invalid_credentials": {"fr": "Identifiants invalides.", "en": "Invalid credentials."},
    "account_disabled": {"fr": "Compte désactivé.", "en": "Account disabled."},
    "email_taken": {"fr": "Cette adresse e-mail est déjà utilisée.", "en": "This email is already in use."},
    "registration_closed": {"fr": "Les inscriptions sont fermées.", "en": "Registration is closed."},
    "not_authenticated": {"fr": "Authentification requise.", "en": "Authentication required."},
    "invalid_token": {"fr": "Jeton invalide ou expiré.", "en": "Invalid or expired token."},
    "forbidden": {"fr": "Accès refusé.", "en": "Access denied."},
    "remediation_unavailable": {
        "fr": "La correction automatique nécessite l'exécuteur GitHub Actions (SECFORGE_EXECUTOR=github).",
        "en": "Automatic fixing requires the GitHub Actions executor (SECFORGE_EXECUTOR=github).",
    },
    "nothing_to_fix": {
        "fr": "Aucun finding de cette sélection n'est corrigeable automatiquement.",
        "en": "None of the selected findings can be fixed automatically.",
    },
    "remediation_in_progress": {
        "fr": "Une correction automatique est déjà en cours pour cette analyse.",
        "en": "An automatic fix is already in progress for this scan.",
    },
    "scan_not_running": {"fr": "Ce scan n'est pas en cours d'exécution.", "en": "This scan is not running."},
    "invalid_payload": {"fr": "Résultat de scan invalide.", "en": "Invalid scan result payload."},
    "payload_too_large": {"fr": "Requête trop volumineuse.", "en": "Request too large."},
    "not_found": {"fr": "Ressource introuvable.", "en": "Resource not found."},
    "rate_limited": {"fr": "Trop de requêtes, réessayez plus tard.", "en": "Too many requests, try again later."},
    "password_too_short": {"fr": "Mot de passe trop court.", "en": "Password too short."},
    "password_too_common": {"fr": "Mot de passe trop courant.", "en": "Password too common."},
    "password_too_weak": {
        "fr": "Le mot de passe doit mélanger au moins 3 types de caractères.",
        "en": "Password must mix at least 3 character classes.",
    },
    "password_contains_email": {
        "fr": "Le mot de passe ne doit pas contenir l'e-mail.",
        "en": "Password must not contain the email.",
    },
    "invalid_repo_url": {"fr": "URL de dépôt refusée : {reason}.", "en": "Repository URL rejected: {reason}."},
    "scan_queued": {"fr": "Analyse mise en file d'attente.", "en": "Scan queued."},
    "scan_not_finished": {"fr": "L'analyse n'est pas terminée.", "en": "The scan is not finished."},
    "sbom_unavailable": {"fr": "SBOM indisponible pour cette analyse.", "en": "SBOM not available for this scan."},
    "justification_required": {
        "fr": "Une justification est requise pour ce statut.",
        "en": "A justification is required for this status.",
    },
    "soc_level_required": {
        "fr": "Niveau SOC N{level} requis.",
        "en": "SOC level L{level} required.",
    },
    "invalid_rule": {"fr": "Règle de détection invalide : {reason}.", "en": "Invalid detection rule: {reason}."},
    "invalid_transition": {"fr": "Transition de statut interdite.", "en": "Status transition not allowed."},
}


def pick_lang(accept_language: str | None) -> str:
    if not accept_language:
        return "fr"
    for part in accept_language.split(","):
        code = part.split(";")[0].strip().lower()[:2]
        if code in ("fr", "en"):
            return code
    return "en"


def t(key: str, lang: str = "fr", **kwargs: object) -> str:
    entry = MESSAGES.get(key)
    if entry is None:
        return key
    return entry.get(lang, entry["en"]).format(**kwargs)
