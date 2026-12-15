"""CLI `secforge` : analyses, rapports et ingestion SOC, utilisable en intégration continue.

Codes de sortie :
  0  succès (aucun finding actif >= seuil)
  1  seuil de sévérité dépassé ou security gate bloquante
  2  erreur (réseau, validation, analyse en échec, délai dépassé)
  3  authentification requise / refusée
"""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path
from typing import Annotated

import httpx
import typer
from rich.console import Console
from rich.table import Table

from secforge_cli.client import DEFAULT_URL, ApiError, AuthError, Credentials, SecForgeClient

app = typer.Typer(help="SecForge — analyse DevSecOps de dépôts Git et SOC.", no_args_is_help=True, add_completion=False)
soc_app = typer.Typer(help="Commandes SOC (ingestion de journaux).", no_args_is_help=True)
app.add_typer(soc_app, name="soc")
console = Console(stderr=True)
SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
EXIT_OK, EXIT_THRESHOLD, EXIT_ERROR, EXIT_AUTH = 0, 1, 2, 3

# Injection du transport HTTP pour les tests (httpx.MockTransport).
_transport: httpx.BaseTransport | None = None


def _client(url: str | None = None) -> SecForgeClient:
    """Identifiants : fichier local, sinon variables SECFORGE_URL / SECFORGE_EMAIL / SECFORGE_PASSWORD (CI)."""
    creds = Credentials.load()
    env_url, email, password = (
        os.environ.get("SECFORGE_URL"),
        os.environ.get("SECFORGE_EMAIL"),
        os.environ.get("SECFORGE_PASSWORD"),
    )
    if url or (env_url and email and password) or creds is None:
        creds = Credentials(url=url or env_url or (creds.url if creds else DEFAULT_URL))
        client = SecForgeClient(creds, _transport, os.environ.get("SECFORGE_LANG", "fr"))
        if email and password:
            client.login(email, password)
        return client
    return SecForgeClient(creds, _transport, os.environ.get("SECFORGE_LANG", "fr"))


def _fail(exc: Exception) -> typer.Exit:
    if isinstance(exc, AuthError):
        console.print(f"[red]Authentification :[/red] {exc} — lancez `secforge login`.")
        return typer.Exit(EXIT_AUTH)
    console.print(f"[red]Erreur :[/red] {exc}")
    return typer.Exit(EXIT_ERROR)


def exceeds(counts: dict[str, int], threshold: str) -> bool:
    limit = SEVERITIES.index(threshold.upper())
    return any(counts.get(s, 0) > 0 for s in SEVERITIES[: limit + 1])


@app.command()
def login(
    url: Annotated[str, typer.Option(help="URL de SecForge", envvar="SECFORGE_URL")] = DEFAULT_URL,
    email: Annotated[str, typer.Option(prompt=True, envvar="SECFORGE_EMAIL")] = "",
    password: Annotated[str, typer.Option(prompt=True, hide_input=True, envvar="SECFORGE_PASSWORD")] = "",
) -> None:
    """Se connecter et enregistrer les jetons (~/.config/secforge/credentials.json, permissions 0600)."""
    try:
        client = SecForgeClient(Credentials(url=url), _transport)
        client.login(email, password)
        client.creds.save()
        me = client.me()
    except (ApiError, httpx.HTTPError) as exc:
        raise _fail(exc) from exc
    console.print(f"[green]Connecté[/green] en tant que {me['email']} ({me['role']}) sur {url}")


@app.command()
def logout() -> None:
    """Révoquer la session côté serveur et supprimer les jetons locaux."""
    creds = Credentials.load()
    if creds:
        SecForgeClient(creds, _transport).logout()
    Credentials.clear()
    console.print("Déconnecté.")


@app.command()
def whoami() -> None:
    """Afficher l'utilisateur courant."""
    try:
        me = _client().me()
    except (ApiError, httpx.HTTPError) as exc:
        raise _fail(exc) from exc
    typer.echo(json.dumps({k: me[k] for k in ("email", "role", "soc_level")}))


def _print_summary(scan: dict) -> None:
    table = Table(title=f"SecForge — {scan['repo_url']}")
    for col in ("Statut", "Gate", "Risque", *SEVERITIES):
        table.add_column(col)
    counts = scan.get("severity_counts") or {}
    table.add_row(
        scan["status"],
        str(scan.get("gate") or "-"),
        f"{scan.get('risk_score', '-')} ({scan.get('risk_grade') or '-'})",
        *[str(counts.get(s, 0)) for s in SEVERITIES],
    )
    console.print(table)
    trend = scan.get("trend") or {}
    if trend:
        console.print(
            f"Tendance : +{trend.get('new', 0)} nouveaux / -{trend.get('resolved', 0)} résolus "
            f"/ {trend.get('persistent', 0)} persistants"
        )


def _wait(client: SecForgeClient, scan_id: str, timeout: int, poll: float) -> dict:
    deadline = time.monotonic() + timeout
    with console.status("Analyse en cours…"):
        while True:
            scan = client.scan(scan_id)
            if scan["status"] in ("completed", "failed"):
                return scan
            if time.monotonic() > deadline:
                raise ApiError(0, f"délai dépassé ({timeout}s) pour l'analyse {scan_id}")
            time.sleep(poll)


def _write_output(client: SecForgeClient, scan_id: str, fmt: str, output: Path | None) -> None:
    if fmt == "table":
        return
    data = client.report(scan_id, fmt)
    if output:
        output.write_bytes(data)
        console.print(f"Rapport {fmt} écrit dans {output}")
    else:
        sys.stdout.buffer.write(data)


@app.command()
def scan(
    repo_url: Annotated[str, typer.Argument(help="URL https:// ou git:// du dépôt")],
    ref: Annotated[str | None, typer.Option("--ref", "-r", help="Branche, tag ou commit")] = None,
    wait: Annotated[bool, typer.Option("--wait/--no-wait", help="Attendre la fin de l'analyse")] = True,
    fail_on: Annotated[str, typer.Option(help="Sévérité minimale provoquant un échec (exit 1)")] = "CRITICAL",
    fail_on_gate: Annotated[bool, typer.Option(help="Échouer si la gate est failed/blocked")] = True,
    fmt: Annotated[str, typer.Option("--format", "-f", help="table | json | sarif | html | pdf")] = "table",
    output: Annotated[Path | None, typer.Option("--output", "-o")] = None,
    timeout: Annotated[int, typer.Option(help="Délai maximal d'attente (s)")] = 1800,
    poll: Annotated[float, typer.Option(help="Intervalle de sondage (s)")] = 3.0,
    url: Annotated[str | None, typer.Option(help="URL de SecForge (sinon configuration locale)")] = None,
) -> None:
    """Soumettre un dépôt à l'analyse et (par défaut) attendre le verdict."""
    if fail_on.upper() not in SEVERITIES:
        raise typer.BadParameter(f"--fail-on doit être parmi {', '.join(SEVERITIES)}")
    if fmt not in ("table", "json", "sarif", "html", "pdf"):
        raise typer.BadParameter("--format invalide")
    try:
        client = _client(url)
        submitted = client.submit_scan(repo_url, ref)
        console.print(f"Analyse [bold]{submitted['id']}[/bold] mise en file.")
        if not wait:
            typer.echo(submitted["id"])
            raise typer.Exit(EXIT_OK)
        result = _wait(client, submitted["id"], timeout, poll)
        _print_summary(result)
        if result["status"] == "failed":
            console.print(f"[red]Analyse en échec :[/red] {result.get('error')}")
            raise typer.Exit(EXIT_ERROR)
        _write_output(client, result["id"], fmt, output)
    except (ApiError, httpx.HTTPError) as exc:
        raise _fail(exc) from exc
    if exceeds(result.get("severity_counts") or {}, fail_on):
        console.print(f"[red]Échec :[/red] findings actifs de sévérité >= {fail_on.upper()}.")
        raise typer.Exit(EXIT_THRESHOLD)
    if fail_on_gate and result.get("gate") in ("failed", "blocked"):
        console.print(f"[red]Échec :[/red] security gate « {result['gate']} ».")
        raise typer.Exit(EXIT_THRESHOLD)
    console.print("[green]Security gate OK.[/green]")


@app.command()
def status(scan_id: str) -> None:
    """Afficher l'état d'une analyse."""
    try:
        _print_summary(_client().scan(scan_id))
    except (ApiError, httpx.HTTPError) as exc:
        raise _fail(exc) from exc


@app.command()
def report(
    scan_id: str,
    fmt: Annotated[str, typer.Option("--format", "-f", help="json | sarif | html | pdf | sbom")] = "json",
    output: Annotated[Path | None, typer.Option("--output", "-o")] = None,
) -> None:
    """Télécharger le rapport d'une analyse (ou son SBOM CycloneDX)."""
    if fmt not in ("json", "sarif", "html", "pdf", "sbom"):
        raise typer.BadParameter("--format invalide")
    try:
        client = _client()
        data = client.sbom(scan_id) if fmt == "sbom" else client.report(scan_id, fmt)
    except (ApiError, httpx.HTTPError) as exc:
        raise _fail(exc) from exc
    if output:
        output.write_bytes(data)
        console.print(f"Écrit : {output}")
    else:
        sys.stdout.buffer.write(data)


@app.command()
def findings(
    scan_id: str,
    severity: Annotated[list[str] | None, typer.Option("--severity", "-s")] = None,
    limit: int = 50,
) -> None:
    """Lister les findings d'une analyse."""
    try:
        page = _client().findings(scan_id, severity=[s.upper() for s in severity or []], page_size=limit)
    except (ApiError, httpx.HTTPError) as exc:
        raise _fail(exc) from exc
    table = Table(title=f"{page['total']} finding(s)")
    for col in ("Sévérité", "Outil", "Titre", "Emplacement", "Statut"):
        table.add_column(col)
    for f in page["items"]:
        loc = f"{f.get('file_path') or ''}{':' + str(f['line']) if f.get('line') else ''}"
        table.add_row(f["severity"], f["tool"], f["title"][:80], loc, f["status"])
    Console().print(table)


@soc_app.command("ingest")
def soc_ingest(
    file: Annotated[Path, typer.Argument(exists=True, dir_okay=False, readable=True)],
    fmt: Annotated[str, typer.Option("--format", "-f")] = "auto",
    host: Annotated[str, typer.Option("--host")] = "",
) -> None:
    """Envoyer un fichier de journaux au SOC (auth.log, access.log, pare-feu, Sysmon JSON...)."""
    if file.stat().st_size > 9 * 1024 * 1024:
        console.print("[red]Fichier trop volumineux (> 9 Mo) : découpez-le.[/red]")
        raise typer.Exit(EXIT_ERROR)
    try:
        res = _client().ingest(file.read_text(encoding="utf-8", errors="replace"), fmt, host)
    except (ApiError, httpx.HTTPError) as exc:
        raise _fail(exc) from exc
    typer.echo(json.dumps(res))


if __name__ == "__main__":
    app()
