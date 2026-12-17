"""Collect scheduled evidence for public images, without registry or API credentials."""

import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from uuid import uuid4

VERIFY = Path(__file__).with_name("real_verify.py")


def pull_public(image):
    # Never use or change credentials left on a shared runner. A transient registry
    # failure should not discard the rest of the batch.
    with tempfile.TemporaryDirectory() as config:
        for delay in (0, 5, 15):
            if delay:
                time.sleep(delay)
            if subprocess.run(["docker", "--config", config, "pull", image]).returncode == 0:
                return True
    return False


def scan(image, out):
    out.mkdir(parents=True)
    summary = out / "summary.md"
    name = "cs-scan-" + uuid4().hex
    stage = "pull"
    try:
        if not pull_public(image):
            return False
        stage = "start"
        try:
            subprocess.run(
                ["docker", "run", "-d", "--name", name, "--network", "none", "--read-only",
                 "--pull=never", "--entrypoint", "sleep", image, "3000"], check=True,
            )
            stage = "verify"
            subprocess.run([sys.executable, str(VERIFY), "--container", name, "--out", str(out)], check=True)
            return summary.is_file()
        finally:
            # Also clean up a container created by Docker before a start failure.
            subprocess.run(["docker", "rm", "-f", name], check=True)
    except (OSError, subprocess.CalledProcessError) as exc:
        print(f"::error::Image {out.name} failed during {stage} or cleanup ({type(exc).__name__})")
        return False
    finally:
        if not summary.is_file():
            summary.write_text(f"Verification incomplete at stage `{stage}`. See the job log.\n", encoding="utf-8")
        if step_summary := os.getenv("GITHUB_STEP_SUMMARY"):
            with open(step_summary, "a", encoding="utf-8") as fh:
                fh.write(f"### {image}\n{summary.read_text(encoding='utf-8')}\n\n")


def main():
    images = [im.strip() for im in os.environ["IMAGES"].split(",") if im.strip()]
    if not images or any(im.startswith("-") or any(c.isspace() for c in im) for im in images):
        print("::error::Expected a comma-separated list of public image references")
        return 1
    ok = True
    for i, image in enumerate(images, 1):
        print(f"::group::{image}", flush=True)
        if not scan(image, Path("results") / str(i)):
            ok = False
        print("::endgroup::", flush=True)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
