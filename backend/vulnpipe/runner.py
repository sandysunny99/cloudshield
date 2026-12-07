"""
Run allow-listed external commands. The only way vulnpipe starts a process.

* Each command is a fixed template; callers fill named slots only.
* Slot values are validated against a strict pattern before use.
* argv lists, never a shell. Timeouts and output caps on every call.
* stderr is redacted before it is stored or shown.
"""

import re
import shutil
import subprocess
import time

IMAGE_ID = r"(?:sha256:)?[a-f0-9]{12,64}"
CONTAINER_ID = r"[a-f0-9]{12,64}"
SAFE_PATH = r"/[A-Za-z0-9_./-]{1,400}"

TEMPLATES = {
    "docker_version": (["docker", "version", "--format", "{{json .}}"], {}),
    "docker_context": (["docker", "context", "show"], {}),
    "docker_ps": (["docker", "ps", "--no-trunc", "--format", "{{json .}}"], {}),
    "docker_ps_all": (["docker", "ps", "-a", "--no-trunc", "--format", "{{json .}}"], {}),
    "docker_inspect": (["docker", "inspect", "--type", "container", "{container_id}"], {"container_id": CONTAINER_ID}),
    "docker_image_inspect": (["docker", "image", "inspect", "{image_id}"], {"image_id": IMAGE_ID}),
    "trivy_version": (["trivy", "version", "--format", "json"], {}),
    "trivy_image": (["trivy", "image", "--image-src", "docker", "--scanners", "vuln",
                     "--format", "json", "--quiet", "{image_id}"], {"image_id": IMAGE_ID}),
    "syft_version": (["syft", "version", "-o", "json"], {}),
    "syft_image": (["syft", "docker:{image_id}", "-o", "syft-json", "-q"], {"image_id": IMAGE_ID}),
    "grype_version": (["grype", "version", "-o", "json"], {}),
    "grype_db_status": (["grype", "db", "status", "-o", "json"], {}),
    "grype_sbom": (["grype", "sbom:{sbom_path}", "-o", "json", "-q"], {"sbom_path": SAFE_PATH}),
}

MAX_OUTPUT = 64 * 1024 * 1024  # bytes

_SECRETISH = re.compile(r"(?i)(password|passwd|secret|token|apikey|api_key|authorization)[^\s]*\s*[:=]\s*\S+")


class CommandRefused(Exception):
    pass


def redact(text, limit=2000):
    text = _SECRETISH.sub(lambda m: m.group(1) + "=[REDACTED]", text or "")
    return text[:limit]


def build_argv(name, **slots):
    if name not in TEMPLATES:
        raise CommandRefused(f"Command '{name}' is not allow-listed")
    argv, patterns = TEMPLATES[name]
    if set(slots) != set(patterns):
        raise CommandRefused(f"Command '{name}' needs slots {sorted(patterns)}")
    for key, pat in patterns.items():
        val = slots[key]
        if not isinstance(val, str) or not re.fullmatch(pat, val) or ".." in val:
            raise CommandRefused(f"Value for {key} rejected")
    # Plain substitution, not str.format: Go templates such as "{{json .}}" must
    # reach docker unchanged (str.format would turn them into "{json .}").
    out = []
    for part in argv:
        for key, val in slots.items():
            part = part.replace("{" + key + "}", val)
        out.append(part)
    return out


def available(binary):
    return shutil.which(binary) is not None


def run(name, timeout=60, **slots):
    """Returns {ok, rc, stdout, stderr, ms, argv0} or raises CommandRefused."""
    argv = build_argv(name, **slots)
    if not available(argv[0]):
        return {"ok": False, "rc": None, "stdout": "", "stderr": f"{argv[0]} not installed",
                "ms": 0, "missing": True, "argv0": argv[0]}
    started = time.monotonic()
    try:
        proc = subprocess.run(argv, capture_output=True, timeout=timeout, shell=False, check=False)
    except subprocess.TimeoutExpired:
        return {"ok": False, "rc": None, "stdout": "", "stderr": f"timed out after {timeout}s",
                "ms": round((time.monotonic() - started) * 1000), "timeout": True, "argv0": argv[0]}
    out = proc.stdout[:MAX_OUTPUT].decode("utf-8", "replace")
    return {"ok": proc.returncode == 0, "rc": proc.returncode, "stdout": out,
            "stderr": redact(proc.stderr.decode("utf-8", "replace")),
            "ms": round((time.monotonic() - started) * 1000), "argv0": argv[0],
            "truncated": len(proc.stdout) > MAX_OUTPUT}
