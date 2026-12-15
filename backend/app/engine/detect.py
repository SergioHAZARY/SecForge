"""Détection des écosystèmes présents dans le dépôt cloné (pilote le choix des scanners)."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from app.engine.workspace import SKIP_DIRS

_IMAGE_RE = re.compile(
    r"^(?:(?:[a-z0-9.-]+(?::\d+)?)/)?[a-z0-9]+(?:[._-][a-z0-9]+)*(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)*"
    r"(?::[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})?(?:@sha256:[a-f0-9]{64})?$"
)
_K8S_RE = re.compile(r"^\s*apiVersion:\s*\S+", re.MULTILINE)
MAX_FILES = 20000


@dataclass
class Detection:
    requirements: list[Path] = field(default_factory=list)
    npm_lockdirs: list[Path] = field(default_factory=list)
    dockerfiles: list[Path] = field(default_factory=list)
    base_images: list[str] = field(default_factory=list)
    ecosystems: set[str] = field(default_factory=set)

    @property
    def has_iac(self) -> bool:
        return bool(self.ecosystems & {"terraform", "kubernetes", "helm", "cloudformation", "docker"})


def parse_base_images(dockerfile_text: str) -> list[str]:
    """Extrait les images FROM réelles (ignore scratch, variables ARG et alias d'étapes)."""
    stages: set[str] = set()
    images: list[str] = []
    for raw in dockerfile_text.splitlines():
        line = raw.strip()
        if not line.upper().startswith("FROM "):
            continue
        tokens = [t for t in line.split()[1:] if not t.startswith("--")]
        if not tokens:
            continue
        image = tokens[0]
        if len(tokens) >= 3 and tokens[1].lower() == "as":
            stages.add(tokens[2].lower())
        if image.lower() == "scratch" or "$" in image or image.lower() in stages:
            continue
        if _IMAGE_RE.match(image) and image not in images:
            images.append(image)
    return images


def detect(src: Path) -> Detection:
    d = Detection()
    count = 0
    for dirpath, dirnames, filenames in os.walk(src):
        dirnames[:] = [x for x in dirnames if x not in SKIP_DIRS and not x.startswith(".git")]
        base = Path(dirpath)
        for name in filenames:
            count += 1
            if count > MAX_FILES:
                return d
            p = base / name
            lower = name.lower()
            if p.is_symlink():
                continue
            if re.fullmatch(r"requirements([-_.][\w.-]*)?\.txt", lower) and len(d.requirements) < 10:
                d.requirements.append(p)
                d.ecosystems.add("python")
            elif lower in ("pyproject.toml", "pipfile.lock", "poetry.lock", "uv.lock"):
                d.ecosystems.add("python")
            elif lower == "package-lock.json" and len(d.npm_lockdirs) < 10:
                d.npm_lockdirs.append(base)
                d.ecosystems.add("node")
            elif lower in ("package.json", "yarn.lock", "pnpm-lock.yaml"):
                d.ecosystems.add("node")
            elif lower == "dockerfile" or lower.startswith("dockerfile.") or lower.endswith(".dockerfile"):
                d.dockerfiles.append(p)
                d.ecosystems.add("docker")
                try:
                    for img in parse_base_images(p.read_text(encoding="utf-8", errors="replace")[:200_000]):
                        if img not in d.base_images and len(d.base_images) < 5:
                            d.base_images.append(img)
                except OSError:
                    pass
            elif lower.endswith((".tf", ".tf.json")):
                d.ecosystems.add("terraform")
            elif lower == "chart.yaml":
                d.ecosystems.add("helm")
            elif lower in ("go.mod",):
                d.ecosystems.add("go")
            elif lower in ("pom.xml", "build.gradle", "build.gradle.kts"):
                d.ecosystems.add("java")
            elif lower in ("gemfile.lock",):
                d.ecosystems.add("ruby")
            elif lower in ("cargo.lock",):
                d.ecosystems.add("rust")
            elif lower in ("composer.lock",):
                d.ecosystems.add("php")
            elif lower.endswith((".yaml", ".yml")) and "kubernetes" not in d.ecosystems:
                try:
                    head = p.read_text(encoding="utf-8", errors="replace")[:4000]
                except OSError:
                    continue
                if _K8S_RE.search(head) and "kind:" in head:
                    d.ecosystems.add("kubernetes")
                elif "AWSTemplateFormatVersion" in head:
                    d.ecosystems.add("cloudformation")
    return d
