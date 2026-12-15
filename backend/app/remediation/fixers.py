"""Correcteurs : chacun modifie un dépôt cloné localement et renvoie ce qu'il a fait (ou pourquoi pas).

Aucun correcteur n'exécute de code du dépôt : npm tourne avec --ignore-scripts dans un conteneur, et les
fichiers YAML/texte sont édités ligne à ligne (diffs minimaux, faciles à relire dans la Pull Request).
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

SHA_RE = re.compile(r"[0-9a-f]{40}")
USES_RE = re.compile(
    r"^(?P<prefix>\s*-?\s*uses:\s*)(?P<q>['\"]?)(?P<action>[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_./-]+)?)"
    r"@(?P<ref>[A-Za-z0-9_.\-/]+)(?P=q)(?P<rest>\s*(?:#.*)?)$"
)
NAME_NORMALIZE = re.compile(r"[-_.]+")


@dataclass
class Outcome:
    applied: list[dict[str, str]] = field(default_factory=list)
    skipped: list[dict[str, str]] = field(default_factory=list)

    def ok(self, item: dict, detail: str) -> None:
        self.applied.append({"finding_id": item["finding_id"], "kind": item["kind"], "detail": detail})

    def skip(self, item: dict, reason: str) -> None:
        self.skipped.append({"finding_id": item["finding_id"], "kind": item["kind"], "reason": reason})


def safe_path(repo: Path, rel: str | None) -> Path | None:
    """Chemin relatif au dépôt : refuse chemins absolus, « .. » et tout composant lien symbolique."""
    if not rel:
        return None
    relative = Path(rel.replace("\\", "/"))
    if relative.is_absolute() or ".." in relative.parts:
        return None
    current = repo
    for part in relative.parts:
        current = current / part
        if current.is_symlink():
            return None
    root = repo.resolve()
    target = current.resolve()
    if target != root and root not in target.parents:
        return None
    return target


# --- GitHub Actions : épinglage par SHA ---------------------------------------------------------------

Resolver = Callable[[str, str], str | None]  # (owner/repo, ref) -> sha


def pin_actions(repo: Path, items: list[dict], resolve: Resolver, out: Outcome) -> None:
    by_file: dict[str, list[dict]] = {}
    for item in items:
        by_file.setdefault(item["file_path"], []).append(item)
    for rel, file_items in by_file.items():
        path = safe_path(repo, rel)
        if path is None or not path.is_file():
            for item in file_items:
                out.skip(item, "fichier introuvable")
            continue
        lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
        for item in file_items:
            idx = (item.get("line") or 0) - 1
            if not 0 <= idx < len(lines):
                out.skip(item, "ligne introuvable")
                continue
            raw = lines[idx]
            newline = raw[len(raw.rstrip("\r\n")) :]
            m = USES_RE.match(raw.rstrip("\r\n"))
            if not m:
                out.skip(item, "pas de « uses: owner/action@ref » sur cette ligne")
                continue
            action, ref = m["action"], m["ref"]
            if SHA_RE.fullmatch(ref):
                out.skip(item, "déjà épinglé")
                continue
            repo_slug = "/".join(action.split("/")[:2])
            sha = resolve(repo_slug, ref)
            if not sha or not SHA_RE.fullmatch(sha):
                out.skip(item, f"référence {ref} introuvable pour {repo_slug}")
                continue
            lines[idx] = f"{m['prefix']}{m['q']}{action}@{sha}{m['q']} # {ref}{newline}"
            out.ok(item, f"{action}@{ref} → {sha[:12]}")
        path.write_text("".join(lines), encoding="utf-8")


# --- Dependabot : délai de « cooldown » ------------------------------------------------------------------


def add_dependabot_cooldown(repo: Path, items: list[dict], out: Outcome, days: int = 7) -> None:
    by_file: dict[str, list[dict]] = {}
    for item in items:
        by_file.setdefault(item["file_path"], []).append(item)
    for rel, file_items in by_file.items():
        path = safe_path(repo, rel)
        if path is None or not path.is_file():
            for item in file_items:
                out.skip(item, "fichier introuvable")
            continue
        lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
        # De bas en haut : les insertions ne décalent pas les lignes restant à traiter.
        for item in sorted(file_items, key=lambda i: i.get("line") or 0, reverse=True):
            idx = (item.get("line") or 0) - 1
            if not 0 <= idx < len(lines) or "package-ecosystem" not in lines[idx]:
                out.skip(item, "entrée « package-ecosystem » introuvable à cette ligne")
                continue
            indent = " " * lines[idx].index("package-ecosystem")
            # Fin du bloc : prochaine ligne non vide moins indentée que les clés de l'entrée.
            end = idx + 1
            while end < len(lines):
                stripped = lines[end].strip()
                if stripped and (len(lines[end]) - len(lines[end].lstrip(" "))) < len(indent):
                    break
                end += 1
            if any(line.strip().startswith("cooldown:") for line in lines[idx:end]):
                out.skip(item, "cooldown déjà présent")
                continue
            lines.insert(idx + 1, f"{indent}cooldown:\n{indent}  default-days: {days}\n")
            out.ok(item, f"cooldown de {days} jours ajouté")
        path.write_text("".join(lines), encoding="utf-8")


# --- pip : requirements*.txt -----------------------------------------------------------------------------


def _norm(name: str) -> str:
    return NAME_NORMALIZE.sub("-", name).lower()


def pin_requirements(repo: Path, items: list[dict], out: Outcome) -> None:
    for item in items:
        path = safe_path(repo, item["file_path"])
        package, version = item.get("package") or "", item.get("fixed_version") or ""
        if path is None or not path.is_file():
            out.skip(item, "fichier introuvable")
            continue
        lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
        pattern = re.compile(
            r"^(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)(?P<extras>\[[^\]]*\])?\s*==\s*(?P<ver>[^\s;#]+)(?P<rest>.*)$"
        )
        done = False
        for i, raw in enumerate(lines):
            body = raw.rstrip("\r\n")
            m = pattern.match(body)
            if m and _norm(m["name"]) == _norm(package):
                if m["ver"] == version:
                    out.skip(item, "déjà à la version corrigée")
                else:
                    newline = raw[len(body) :]
                    lines[i] = f"{m['name']}{m['extras'] or ''}=={version}{m['rest']}{newline}"
                    out.ok(item, f"{package} {m['ver']} → {version}")
                done = True
                break
        if not done:
            out.skip(item, f"{package}==… absent (dépendance non épinglée ou transitive)")
        path.write_text("".join(lines), encoding="utf-8")


# --- npm : npm audit fix (lockfile uniquement) ------------------------------------------------------------

NpmRunner = Callable[[Path], tuple[int, str]]  # dossier du projet -> (code retour, sortie)


def npm_audit_fix(repo: Path, items: list[dict], run_npm: NpmRunner, out: Outcome) -> None:
    by_dir: dict[str, list[dict]] = {}
    for item in items:
        rel_dir = str(Path(item["file_path"] or "package-lock.json").parent)
        by_dir.setdefault(rel_dir, []).append(item)
    for rel_dir, dir_items in by_dir.items():
        folder = safe_path(repo, rel_dir) if rel_dir not in ("", ".") else repo
        if folder is None or not (folder / "package.json").is_file():
            for item in dir_items:
                out.skip(item, "package.json introuvable")
            continue
        lock = folder / "package-lock.json"
        before = lock.read_bytes() if lock.is_file() else b""
        code, output = run_npm(folder)
        after = lock.read_bytes() if lock.is_file() else b""
        if after and after != before:
            for item in dir_items:
                out.ok(item, f"package-lock.json mis à jour par « npm audit fix » ({rel_dir})")
        else:
            reason = "aucune mise à jour compatible (une version majeure serait nécessaire)"
            if code not in (0, 1):
                reason = f"npm audit fix a échoué (code {code}) : {output.strip()[-200:]}"
            for item in dir_items:
                out.skip(item, reason)
