"""Point d'entrée par défaut de l'image backend pour les plateformes PaaS (SnapDeploy, Render, Koyeb…).

Lit le port dans $PORT (convention PaaS, 8000 par défaut) et fait confiance aux en-têtes X-Forwarded-*
du proxy de la plateforme (FORWARDED_ALLOW_IPS, « 127.0.0.1 » par défaut). docker compose et Helm
lancent uvicorn directement et ne passent pas par ce module.
"""

from __future__ import annotations

import os

import uvicorn


def port_from_env() -> int:
    value = os.environ.get("PORT", "8000")
    port = int(value)
    if not 1 <= port <= 65535:
        raise ValueError(f"PORT invalide : {value}")
    return port


def main() -> None:
    uvicorn.run(
        "app.main:app",
        host="0.0.0.0",  # noqa: S104 — écoute du conteneur, exposé par la plateforme
        port=port_from_env(),
        proxy_headers=True,
        forwarded_allow_ips=os.environ.get("FORWARDED_ALLOW_IPS", "127.0.0.1"),
        server_header=False,
    )


if __name__ == "__main__":
    main()
