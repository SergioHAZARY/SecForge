"""Runner Kubernetes : chaque outil s'exécute dans un Pod éphémère du namespace des scanners.

Le workspace est un PVC ReadWriteMany partagé (sous-chemin = identifiant du scan). Le Pod est
durci (runAsNonRoot, seccomp RuntimeDefault, capabilities supprimées, FS en lecture seule) et
soumis à la NetworkPolicy du namespace (sortie Internet uniquement).
"""

from __future__ import annotations

import time
import uuid

from app.core.config import get_settings
from app.engine.runner import ContainerSpec, RunnerError, RunResult


class KubernetesRunner:
    def __init__(self) -> None:
        from kubernetes import client, config

        try:
            config.load_incluster_config()
        except config.ConfigException:
            config.load_kube_config()
        self.core = client.CoreV1Api()
        self.k8s = client
        self.settings = get_settings()

    def _pod(self, spec: ContainerSpec, name: str):  # type: ignore[no-untyped-def]
        k = self.k8s
        mounts, volumes = [], []
        for i, m in enumerate(spec.mounts):
            vol = f"ws{i}"
            # Les cibles /workspaces/<scan> deviennent des sous-chemins du PVC partagé.
            mounts.append(k.V1VolumeMount(name=vol, mount_path=m.target, read_only=m.read_only))
            volumes.append(
                k.V1Volume(
                    name=vol,
                    persistent_volume_claim=k.V1PersistentVolumeClaimVolumeSource(
                        claim_name=self.settings.k8s_workspace_pvc
                        if m.source == self.settings.workspace_volume
                        else m.source
                    ),
                )
            )
        mounts.append(k.V1VolumeMount(name="tmp", mount_path="/tmp"))  # noqa: S108
        volumes.append(k.V1Volume(name="tmp", empty_dir=k.V1EmptyDirVolumeSource(size_limit="1Gi")))
        uid, gid = (int(x) for x in spec.user.split(":"))
        container = k.V1Container(
            name="tool",
            image=spec.image,
            args=spec.args,
            command=spec.entrypoint,
            working_dir=spec.workdir,
            env=[k.V1EnvVar(name=key, value=val) for key, val in spec.env.items()],
            volume_mounts=mounts,
            resources=k.V1ResourceRequirements(
                limits={"memory": spec.mem_limit.replace("g", "Gi"), "cpu": "2"},
                requests={"memory": "256Mi", "cpu": "250m"},
            ),
            security_context=k.V1SecurityContext(
                run_as_non_root=True,
                run_as_user=uid,
                run_as_group=gid,
                allow_privilege_escalation=False,
                read_only_root_filesystem=spec.read_only_rootfs,
                capabilities=k.V1Capabilities(drop=["ALL"]),
                seccomp_profile=k.V1SeccompProfile(type="RuntimeDefault"),
            ),
        )
        return k.V1Pod(
            metadata=k.V1ObjectMeta(
                name=name,
                labels={
                    "app.kubernetes.io/part-of": "secforge",
                    "secforge.role": "scanner",
                    "secforge.tool": spec.tool,
                },
            ),
            spec=k.V1PodSpec(
                restart_policy="Never",
                containers=[container],
                volumes=volumes,
                automount_service_account_token=False,
                enable_service_links=False,
                active_deadline_seconds=spec.timeout or self.settings.scan_timeout_seconds,
                security_context=k.V1PodSecurityContext(fs_group=gid),
            ),
        )

    def run(self, spec: ContainerSpec) -> RunResult:
        ns = self.settings.k8s_namespace
        name = f"secforge-{spec.tool or 'tool'}-{uuid.uuid4().hex[:8]}".lower().replace("_", "-")
        started = time.monotonic()
        self.core.create_namespaced_pod(ns, self._pod(spec, name))
        deadline = started + (spec.timeout or self.settings.scan_timeout_seconds) + 30
        try:
            while True:
                pod = self.core.read_namespaced_pod(name, ns)
                phase = pod.status.phase if pod.status else None
                if phase in ("Succeeded", "Failed"):
                    break
                if time.monotonic() > deadline:
                    return RunResult(124, "", "timeout", int((time.monotonic() - started) * 1000), True)
                time.sleep(2)
            statuses = (pod.status.container_statuses if pod.status else None) or []
            state = statuses[0].state.terminated if statuses and statuses[0].state else None
            logs = self.core.read_namespaced_pod_log(name, ns, container="tool")
            return RunResult(int(state.exit_code if state else 1), logs, "", int((time.monotonic() - started) * 1000))
        except self.k8s.exceptions.ApiException as exc:
            raise RunnerError(str(exc)) from exc
        finally:
            self.core.delete_namespaced_pod(name, ns, grace_period_seconds=0)
