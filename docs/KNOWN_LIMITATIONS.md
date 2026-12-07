# Known limitations

* **No real scan yet.** See `REAL_CONTAINER_VERIFICATION.md`. Nothing here measures accuracy.
* **Reachability is never analysed.** Every assessment says `reachability: unknown`.
* **Version comparisons.** These are done only for PyPI (PEP 440) and plain semver ecosystems. Distro packages (deb, rpm, apk) rely on the scanner's distro data. For them, the advisory check stays "unknown".
* **"Affected" is the conservative default.** A scanner match with no contradicting evidence is marked affected. The candidate still needs an admin review before it is published.
* **Image scope only.** Image scans do not cover mounted volumes, the writable layer, runtime-installed packages or the host kernel.
* **Single-process store.** Assets, findings and cases live in a JSON file. Scan jobs run in a background thread. On Render the filesystem is not persistent between deploys.
* **Trace integrity.** The hash chain detects edits, deletions and reordering. It cannot detect truncation of the newest events, because there is no external signed checkpoint.
* **OPA policy is untested.** The Rego file has not been run under OPA. The Python copy of the same rules is tested.
* **OpenVEX validation.** The validator implements the v0.2.0 rules as written. It has not been run against the published schema file.
* **No tenants.** Every signed-in user sees all assets.
* **Cloudflare edge blocking has no trigger.** The failed-auth handler is never called, and in any case it stays dry-run unless `AUTO_BLOCK_MODE=enforce` is set.
* **Wazuh Cloud key.** It is shown only as configured. The console API cannot read alerts.
