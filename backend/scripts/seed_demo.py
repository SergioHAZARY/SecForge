"""Peuple une instance de développement avec des données de démonstration SANS Docker.

Les scanners sont simulés à partir des sorties réelles figées (tests/fixtures/scanners) et le
dépôt `demo/vulnerable-app` sert de source. Les journaux d'attaque de tests/fixtures/logs
alimentent le SOC. Usage :

    cd backend && SECFORGE_DATABASE_URL=... SECFORGE_JWT_SECRET=... \\
      uv run python scripts/seed_demo.py admin@secforge.local 'Un-Mot-De-Passe-Solide!'
"""

from __future__ import annotations

import asyncio
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from sqlalchemy import select  # noqa: E402

from app.core.config import get_settings  # noqa: E402
from app.core.security import hash_password  # noqa: E402
from app.db.session import get_sessionmaker  # noqa: E402
from app.engine.runner import ContainerSpec, FakeRunner, RunResult  # noqa: E402
from app.engine.service import execute_scan  # noqa: E402
from app.models.project import Project  # noqa: E402
from app.models.scan import Scan  # noqa: E402
from app.models.user import Role, User  # noqa: E402
from app.soc.parsers import parse_text  # noqa: E402
from app.soc.service import ingest_events, seed_builtin_rules  # noqa: E402

FIX = ROOT / "tests" / "fixtures"
DEMO = ROOT.parent / "demo" / "vulnerable-app"


def fixture_runner(ws_root: Path) -> FakeRunner:
    def out(name: str, code: int = 0) -> RunResult:
        return RunResult(code, (FIX / "scanners" / name).read_text(), "", 1200)

    def clone(spec: ContainerSpec) -> RunResult:
        scan_dir = spec.args[-1].split("/")[2]
        shutil.copytree(DEMO, ws_root / scan_dir / "src")
        return RunResult(0, "", "", 800)

    return FakeRunner(
        {
            "git-clone": clone,
            "git-rev-parse": RunResult(0, "4f1c2a9e" * 5, "", 5),
            "semgrep": out("semgrep.json", 1),
            "gitleaks": out("gitleaks.json"),
            "trivy-fs": out("trivy_fs.json"),
            "trivy-config": out("trivy_config.json"),
            "trivy-image": out("trivy_image.json"),
            "checkov": out("checkov.json"),
            "pip-audit": out("pip_audit.json", 1),
            "npm-audit": out("npm_audit.json", 1),
            "syft": out("syft_cyclonedx.json"),
        }
    )


async def main(email: str, password: str) -> None:
    settings = get_settings()
    ws_root = Path(tempfile.mkdtemp(prefix="secforge-ws-"))
    settings.workspace_root = str(ws_root)
    maker = get_sessionmaker()
    async with maker() as session:
        await seed_builtin_rules(session)
        user = await session.scalar(select(User).where(User.email == email.lower()))
        if user is None:
            user = User(
                email=email.lower(),
                password_hash=hash_password(password),
                full_name="Admin SecForge",
                role=Role.admin,
                soc_level=3,
            )
            session.add(user)
            await session.flush()
        project = await session.scalar(select(Project).where(Project.owner_id == user.id))
        if project is None:
            project = Project(
                owner_id=user.id, name="demo/vulnerable-app", repo_url="https://github.com/secforge/vulnerable-app"
            )
            session.add(project)
            await session.flush()
        scan = Scan(project_id=project.id, requested_by=user.id, repo_url=project.repo_url, ref="main")
        session.add(scan)
        await session.commit()
        scan_id = scan.id
    # La validation DNS est court-circuitée : démo hors-ligne.
    import app.engine.url_validation as uv

    uv.system_resolver = lambda h, p: ["140.82.121.4"]  # type: ignore[assignment]
    await execute_scan(scan_id, fixture_runner(ws_root))
    async with maker() as session:
        for name in ("auth.log", "access.log", "firewall.log", "sysmon.jsonl"):
            events, _ = parse_text((FIX / "logs" / name).read_text(), host="lab")
            res = await ingest_events(session, events)
            print(f"{name}: {res['stored']} events, {res['alerts_created']} alerts")
        await session.commit()
    print(f"Scan de démonstration {scan_id} terminé.")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: seed_demo.py <email> <password>")
    asyncio.run(main(sys.argv[1], sys.argv[2]))
