"""
Read-only Docker discovery.

Runs only `docker version`, `docker context show`, `docker ps` and
`docker inspect` through runner's allow-list. It never starts, stops, execs,
pulls or exports anything. Output is reduced to the fields CloudShield needs:
no environment variables, no labels, and host paths of mounts are redacted.

Which Docker engine is used is the operator's choice (DOCKER_HOST / docker
context on the host that runs the backend). The backend never mounts or
exposes the Docker socket itself.
"""

import hashlib
import json
from datetime import datetime, timezone

from vulnpipe import runner


def _now():
    return datetime.now(timezone.utc).isoformat()


def status():
    """connected | not_connected | cli_missing, with engine version when known."""
    if not runner.available("docker"):
        return {"state": "cli_missing", "message": "Docker CLI is not installed on the backend host.",
                "checked_at": _now()}
    res = runner.run("docker_version", timeout=15)
    if not res["ok"]:
        return {"state": "not_connected", "message": "Docker engine not reachable from the backend host.",
                "detail": res["stderr"][:300], "checked_at": _now()}
    try:
        info = json.loads(res["stdout"])
    except ValueError:
        info = {}
    ctx = runner.run("docker_context", timeout=10)
    server = info.get("Server") or {}
    return {"state": "connected", "checked_at": _now(),
            "context": ctx["stdout"].strip() if ctx["ok"] else None,
            "server_version": server.get("Version"), "api_version": server.get("ApiVersion"),
            "os": server.get("Os"), "arch": server.get("Arch")}


def _redact_path(path):
    if not path:
        return None
    return "host-path:" + hashlib.sha256(path.encode()).hexdigest()[:12]


def _ports(port_bindings):
    out = []
    for cport, binds in (port_bindings or {}).items():
        for b in binds or []:
            out.append({"container_port": cport, "host_ip": b.get("HostIp") or "",
                        "host_port": b.get("HostPort") or ""})
    return out


def sanitize_container(raw):
    """Keep identity and security-relevant runtime config only."""
    cfg = raw.get("Config") or {}
    host = raw.get("HostConfig") or {}
    state = raw.get("State") or {}
    return {
        "container_id": raw.get("Id"),
        "name": (raw.get("Name") or "").lstrip("/"),
        "status": state.get("Status"),
        "started_at": state.get("StartedAt"),
        "image_id": raw.get("Image"),
        "image_ref": cfg.get("Image"),
        "runtime": {
            "user": cfg.get("User") or "",
            "privileged": bool(host.get("Privileged")),
            "readonly_rootfs": bool(host.get("ReadonlyRootfs")),
            "cap_add": host.get("CapAdd") or [],
            "cap_drop": host.get("CapDrop") or [],
            "security_opt": host.get("SecurityOpt") or [],
            "network_mode": host.get("NetworkMode"),
            "pid_mode": host.get("PidMode") or "",
            "restart_policy": (host.get("RestartPolicy") or {}).get("Name"),
            "published_ports": _ports(host.get("PortBindings")),
            "mounts": [{"type": m.get("Type"), "destination": m.get("Destination"), "rw": bool(m.get("RW")),
                        "source": _redact_path(m.get("Source")) if m.get("Type") == "bind" else m.get("Name")}
                       for m in raw.get("Mounts") or []],
        },
        # Env and labels are deliberately not collected.
    }


def sanitize_image(raw):
    return {
        "image_id": raw.get("Id"),
        "repo_digests": raw.get("RepoDigests") or [],  # empty for local-only builds; never invented
        "repo_tags": raw.get("RepoTags") or [],
        "os": raw.get("Os"), "arch": raw.get("Architecture"),
        "created": raw.get("Created"),
    }


def discover(include_stopped=False):
    """List containers and inspect each one. Returns {status, containers, images, errors}."""
    st = status()
    if st["state"] != "connected":
        return {"status": st, "containers": [], "images": {}, "errors": []}
    listing = runner.run("docker_ps_all" if include_stopped else "docker_ps", timeout=20)
    if not listing["ok"]:
        return {"status": dict(st, state="partial"), "containers": [], "images": {},
                "errors": [{"step": "ps", "detail": listing["stderr"][:300]}]}
    containers, images, errors = [], {}, []
    for line in listing["stdout"].splitlines():
        try:
            cid = json.loads(line).get("ID", "")
        except ValueError:
            continue
        try:
            res = runner.run("docker_inspect", timeout=15, container_id=cid)
        except runner.CommandRefused as e:
            errors.append({"step": "inspect", "container": cid[:12], "detail": str(e)})
            continue
        if not res["ok"]:
            errors.append({"step": "inspect", "container": cid[:12], "detail": res["stderr"][:200]})
            continue
        try:
            raw = json.loads(res["stdout"])[0]
        except (ValueError, IndexError):
            errors.append({"step": "inspect", "container": cid[:12], "detail": "unparseable output"})
            continue
        c = sanitize_container(raw)
        c["observed_at"] = _now()
        containers.append(c)
        iid = c["image_id"]
        if iid and iid not in images:
            try:
                ires = runner.run("docker_image_inspect", timeout=15, image_id=iid)
                if ires["ok"]:
                    images[iid] = sanitize_image(json.loads(ires["stdout"])[0])
                else:
                    errors.append({"step": "image_inspect", "image": iid[:19], "detail": ires["stderr"][:200]})
            except (runner.CommandRefused, ValueError, IndexError) as e:
                errors.append({"step": "image_inspect", "image": iid[:19], "detail": str(e)[:200]})
    return {"status": st, "containers": containers, "images": images, "errors": errors}
