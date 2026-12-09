"""
CloudShield Flask API v2.0
Backend API with CORS, rate limiting, and real-time security scanning.
"""

import logging
from logging_config import configure_logging
configure_logging()   # must be first — initialises all child loggers

_log = logging.getLogger("cloudshield.api")

import json
import os
import sys
import time
import tempfile
import threading
import queue
import yaml
import boto3
import re
import requests
from botocore.exceptions import ClientError, BotoCoreError
from botocore.config import Config
import hmac
import hashlib
from functools import wraps
from flask import Flask, jsonify, request, abort, Response, stream_with_context, g

# SSE event bus — routes push events here, /api/stream reads from it
import redis
redis_client = redis.Redis.from_url(
    os.environ.get("REDIS_URL", "redis://localhost:6379"),
    decode_responses=True,
    socket_connect_timeout=2,
    socket_timeout=2
)

from datetime import datetime, timezone
from flask_cors import CORS
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

try:
    from main import run_pipeline, run_demo
except Exception as _import_err:
    _log.warning(f"Could not import run_pipeline/run_demo: {_import_err}")
    run_pipeline = None
    run_demo = None
from policy_engine import evaluate_with_python
from correlation import correlate
from risk_engine import compute_risk_scores
from remediation import generate_remediations
from compliance import map_compliance, get_compliance_summary
from scanner import parse_trivy_output, get_scan_summary
from services.storage_service import check_storage_public
from database import db, FailedAuth, BlockedIP, AttackMetric


CACHE_FILE = os.path.join(os.path.dirname(__file__), "results_cache.json")
CACHE_TTL = 300  # 5 minutes


def create_app():
    app = Flask(__name__)

    # Database setup
    app.config['SQLALCHEMY_DATABASE_URI'] = os.environ.get('DATABASE_URL', 'sqlite:///cloudshield.db')
    app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
    db.init_app(app)
    
    with app.app_context():
        db.create_all()

    # ── CORS Hardening: explicit allow-list ──
    _cors_default = "http://localhost:5173,https://cloudshield-vtah.vercel.app"
    ALLOWED_ORIGINS = [
        o.strip() for o in
        os.environ.get("ALLOWED_ORIGINS", _cors_default).split(",")
        if o.strip()
    ]
    # Optional regexes, e.g. for Vercel preview deployments:
    # ALLOWED_ORIGIN_PATTERNS=^https://cloudshield-vtah-git-[a-z0-9-]+\.vercel\.app$
    for _pat in os.environ.get("ALLOWED_ORIGIN_PATTERNS", "").split(","):
        if _pat.strip():
            ALLOWED_ORIGINS.append(re.compile(_pat.strip()))
    CORS(
        app,
        resources={r"/api/*": {"origins": ALLOWED_ORIGINS}},
        supports_credentials=False,
        methods=["GET", "POST", "PUT", "OPTIONS"],
        allow_headers=["Content-Type", "Authorization"]
    )

    TRUST_CF_HEADER = os.environ.get("TRUST_CF_CONNECTING_IP", "false").lower() == "true"

    def get_cf_ip():
        # CF-Connecting-IP is client-controlled unless the app is only
        # reachable through Cloudflare. Trust it only when told to.
        if TRUST_CF_HEADER:
            return request.headers.get("CF-Connecting-IP", get_remote_address())
        return get_remote_address()

    limiter = Limiter(get_cf_ip, app=app, default_limits=["20000 per day", "5000 per hour"])

    # ── SOC Event Timeline (in-memory, last 100 events) ──
    SOC_TIMELINE = []

    # ── Attack Rate Tracker ──
    ATTACK_TRACKER = {"rate_window": [], "peak_rate": 0}

    def add_soc_event(level: str, message: str):
        """Append to SOC timeline and emit structured log."""
        entry = {
            "level": level,
            "message": message,
            "timestamp": datetime.now(timezone.utc).isoformat()
        }
        SOC_TIMELINE.insert(0, entry)
        if len(SOC_TIMELINE) > 100:
            SOC_TIMELINE.pop()
        log_fn = _log.warning if level in ("WARNING", "CRITICAL") else _log.info
        log_fn("[SOC] [%s] %s", level, message)

    @app.before_request
    def log_request_info():
        # Keep OPTIONS bypass clean
        if request.endpoint == 'OPTIONS':
            return

    def _load_cache():
        if os.path.exists(CACHE_FILE):
            try:
                with open(CACHE_FILE, "r") as f:
                    cache = json.load(f)
                ts = cache.get("cached_at", 0)
                if time.time() - ts < CACHE_TTL:
                    return cache.get("data")
            except (json.JSONDecodeError, KeyError):
                pass
        return None

    def _save_cache(data):
        try:
            with open(CACHE_FILE, "w") as f:
                json.dump({"cached_at": time.time(), "data": data}, f, indent=2, default=str)
        except Exception:
            pass  # Render's ephemeral FS may block writes

    # ── Health Check ──
    @app.route("/")
    def health():
        return jsonify({"status": "ok", "service": "cloudshield-api", "timestamp": datetime.now().isoformat()})

    @app.route("/api/results")
    def api_results():
        cached = _load_cache()
        if cached:
            return jsonify({"status": "cached", "data": cached})
        return jsonify({"status": "no_data", "data": None})

    
    from services import integrations
    _cf = integrations.cloudflare_credentials()   # CLOUDFLARE_* or legacy CF_* names
    CF_API_TOKEN = _cf["token"]
    CF_ZONE_ID = _cf["zone_id"]
    CF_ACCOUNT_ID = _cf["account_id"]
    CF_RULES_URL = integrations.cloudflare_access_rules_url()
    SAFE_IPS = [ip.strip() for ip in os.environ.get("SAFE_IPS", "").split(",") if ip.strip()]

    def _cleanup_expired_bans():
        with app.app_context():
            while True:
                time.sleep(60)
                now = time.time()
                try:
                    expired = BlockedIP.query.filter(BlockedIP.expires_at < now).all()
                except Exception:
                    continue  # Wait for db init
                
                for b in expired:
                    if b.rule_id and CF_API_TOKEN and CF_RULES_URL:
                        print(f"[SECURITY] Unblocking IP {b.ip} (Ban expired)")
                        url = f"{CF_RULES_URL}/{b.rule_id}"
                        headers = {"Authorization": f"Bearer {CF_API_TOKEN}", "Content-Type": "application/json"}
                        try:
                            res = requests.delete(url, headers=headers, timeout=5)
                            if res.status_code == 200:
                                print(f"[CF-API] Lifted block for {b.ip}")
                            else:
                                print(f"[CF-API] Failed to lift block for {b.ip} - {res.status_code}")
                        except Exception as e:
                            print(f"[CF-API] Failed targeting Edge API: {str(e)}")
                    
                    # Cleanup local DB
                    db.session.delete(b)
                    fa = FailedAuth.query.get(b.ip)
                    if fa:
                        db.session.delete(fa)
                        
                if expired:
                    try:
                        db.session.commit()
                    except:
                        db.session.rollback()

    # Start cleanup thread
    threading.Thread(target=_cleanup_expired_bans, daemon=True).start()

    AUTO_BLOCK_MODE = os.environ.get("AUTO_BLOCK_MODE", "dry_run").lower()

    def block_ip_in_cloudflare(ip):
        # C-05: never write to the edge by default. In dry_run the proposed
        # block is only recorded; set AUTO_BLOCK_MODE=enforce to apply it.
        if AUTO_BLOCK_MODE != "enforce":
            add_soc_event("INFO", f"[dry-run] Would block {ip} at Cloudflare edge (AUTO_BLOCK_MODE={AUTO_BLOCK_MODE}).")
            return
        if not CF_API_TOKEN or not CF_RULES_URL:
            print(f"[SECURITY][WARNING] Would block IP {ip} in Cloudflare, but Cloudflare credentials are not set.")
            return

        def _block_async():
            print(f"[CRITICAL] Initiating async Cloudflare block for IP: {ip}")
            url = CF_RULES_URL
            
            headers = {
                "Authorization": f"Bearer {CF_API_TOKEN}",
                "Content-Type": "application/json"
            }
            
            payload = {
                "mode": "block",
                "configuration": {
                    "target": "ip",
                    "value": ip
                },
                "notes": "Auto-blocked by CloudShield due to repeated spoofing attempts"
            }
            
            try:
                res = requests.post(url, headers=headers, json=payload, timeout=5)
                if res.status_code == 200:
                    data = res.json()
                    rule_id = data.get("result", {}).get("id")
                    if rule_id:
                        with app.app_context():
                            b = BlockedIP.query.get(ip)
                            if b:
                                b.rule_id = rule_id
                                db.session.commit()
                    print(f"[SECURITY][SUCCESS] Edge block applied successfully for IP: {ip} (Rule: {rule_id})")
                else:
                    print(f"[SECURITY][ERROR] Failed to block IP at Edge: {res.status_code} - {res.text}")
            except Exception as e:
                print(f"[SECURITY][ERROR] Failed targeting Edge API: {str(e)}")

        # Run async to not hang the flask thread
        threading.Thread(target=_block_async, daemon=True).start()

    def handle_failed_auth(ip):
        if ip in SAFE_IPS:
            print(f"[SECURITY][INFO] Failed auth from SAFE_IP: {ip}. Ignoring.")
            return
            
        now = time.time()
        fa = FailedAuth.query.get(ip)
        if not fa:
            fa = FailedAuth(ip=ip, count=0, first_attempt=now)
            db.session.add(fa)
        
        # Reset counter after 5 minutes
        if now - fa.first_attempt > 300:
            fa.count = 0
            fa.first_attempt = now
            
        fa.count += 1
        db.session.commit()
        
        print(f"[SECURITY][FAILED_AUTH] IP={ip} Attempts={fa.count}/5")
        add_soc_event("WARNING", f"Bad auth attempt from {ip} — attempt {fa.count}/5")

        # Track attack rate
        ATTACK_TRACKER["rate_window"].append(now)
        ATTACK_TRACKER["rate_window"] = [t for t in ATTACK_TRACKER["rate_window"] if now - t < 60]
        cur_rate = len(ATTACK_TRACKER["rate_window"])
        if cur_rate > ATTACK_TRACKER["peak_rate"]:
            ATTACK_TRACKER["peak_rate"] = cur_rate

        if fa.count >= 5:
            existing_block = BlockedIP.query.get(ip)
            if not existing_block:
                print(f"[CRITICAL] Blocking IP {ip} after 5 failed auth attempts")
                new_block = BlockedIP(ip=ip, rule_id=None, banned_at=now, expires_at=now + 3600)
                db.session.add(new_block)
                db.session.commit()
                add_soc_event("CRITICAL", f"IP {ip} auto-blocked for repeated spoofing (5 failed auth attempts).")
                block_ip_in_cloudflare(ip)

    @app.route("/api/security-metrics", methods=["GET"])
    def api_security_metrics():
        try:
            now = time.time()
            active_blocks = []
            for b in BlockedIP.query.all():
                active_blocks.append({
                    "ip": b.ip,
                    "time_remaining_seconds": max(0, int(b.expires_at - now)),
                    "rule_id": b.rule_id
                })

            attacks = []
            for tr in FailedAuth.query.filter(FailedAuth.count > 0).all():
                attacks.append({
                    "ip": tr.ip,
                    "attempts": tr.count,
                    "first_attempt": tr.first_attempt
                })

            # Compute current attack rate (rolling 60s window)
            ATTACK_TRACKER["rate_window"] = [
                t for t in ATTACK_TRACKER.get("rate_window", []) if now - t < 60
            ]
            current_rate = len(ATTACK_TRACKER.get("rate_window", []))

            return jsonify({
                "status": "success",
                "metrics": {
                    "total_blocked": len(active_blocks),
                    "total_attack_ips": len(attacks),
                    "attack_rate": current_rate,
                    "peak_attack_rate": ATTACK_TRACKER.get("peak_rate", 0),
                    "blocked_ips": active_blocks,
                    "recent_attacks": attacks
                }
            })
        except Exception as exc:
            return jsonify({"status": "error", "message": "Internal error"}), 500

    @app.route("/api/soc-timeline", methods=["GET"])
    def api_soc_timeline():
        """Return the last N SOC events (default 50)."""
        try:
            limit = min(int(request.args.get("limit", 50)), 100)
            events = SOC_TIMELINE[:limit] if SOC_TIMELINE else []
            return jsonify({"status": "success", "events": events})
        except Exception as exc:
            return jsonify({"status": "error", "message": "Internal error"}), 500

    # -------------------------------------------------------------------
    # Threat Intelligence + External Integrations
    # -------------------------------------------------------------------
    from services.threat_intel_service import enrich_ip, enrich_cve
    from services.alert_service import trigger_alert, get_recent_alerts

    def send_slack_alert(msg):
        webhook = os.environ.get("SLACK_WEBHOOK_URL")
        if webhook:
            try:
                import requests as _req
                _req.post(webhook, json={"text": f"🚨 CloudShield Alert: {msg}"}, timeout=2)
            except Exception: pass
        # Always trigger internal alert system
        trigger_alert("CRITICAL", "agent-scan", msg)

    @app.route("/api/threat-intel/<ip>", methods=["GET"])
    @limiter.limit("30 per minute")
    def api_threat_intel(ip):
        """Real-time IP threat enrichment using Shodan, AbuseIPDB, GreyNoise, OTX, VirusTotal."""
        import ipaddress
        try:
            ip = str(ipaddress.ip_address(ip.strip()))
        except ValueError:
            return jsonify({"status": "error", "message": "A valid IPv4 or IPv6 address is required"}), 400
        result = enrich_ip(ip)
        return jsonify({"status": "success", "data": result})

    @app.route("/api/cve/<cve_id>", methods=["GET"])
    @limiter.limit("20 per minute")
    def api_cve_lookup(cve_id):
        """Real-time CVE enrichment from NIST NVD."""
        cve_id = cve_id.strip().upper()
        if not re.fullmatch(r"CVE-\d{4}-\d{4,7}", cve_id):
            return jsonify({"status": "error", "message": "Expected an id like CVE-2024-12345"}), 400
        result = enrich_cve(cve_id)
        return jsonify({"status": "success", "data": result})



    from flask import Response

    from services.auth_service import verify_credentials, generate_token, decode_token, require_role

    @app.route("/api/auth/login", methods=["POST", "OPTIONS"])
    @limiter.limit("5 per minute", methods=["POST"])  # CORS preflights must not use up sign-in attempts
    def api_auth_login():
        if request.method == "OPTIONS":
            return jsonify({}), 200
        
        body = request.get_json(silent=True) or {}
        username = body.get("username", "")
        password = body.get("password", "")
        
        user = verify_credentials(username, password)
        if not user:
            return jsonify({"status": "error", "message": "Invalid credentials"}), 401
            
        token = generate_token(username, user["role"])
        return jsonify({"status": "success", "token": token, "user": {"name": user["name"], "role": user["role"]}})

    @app.route("/api/auth/me", methods=["GET"])
    def api_auth_me():
        auth_header = request.headers.get("Authorization", "")
        if not auth_header.startswith("Bearer "):
            return jsonify({"status": "error", "message": "Missing token"}), 401
            
        token = auth_header.split(" ")[1]
        decoded = decode_token(token)
        if "error" in decoded:
            return jsonify({"status": "error", "message": decoded["error"]}), 401
            
        return jsonify({"status": "success", "user": {"username": decoded["sub"], "role": decoded["role"]}})

    from services.case_management_service import create_case, get_cases, get_case, update_case

    @app.route("/api/cases", methods=["GET", "POST", "OPTIONS"])
    @require_role("analyst")
    def api_cases():
        if request.method == "OPTIONS":
            return jsonify({}), 200
        if request.method == "POST":
            body = request.get_json(silent=True) or {}
            title = body.get("title", "New Investigation")
            desc = body.get("description", "")
            # Assuming analyst user for now
            case = create_case(title, desc, created_by=g.identity["sub"])
            return jsonify({"status": "success", "data": case}), 201
        return jsonify({"status": "success", "data": get_cases()})

    @app.route("/api/cases/<case_id>", methods=["GET", "PUT", "OPTIONS"])
    @require_role("analyst")
    def api_case_detail(case_id):
        if request.method == "PUT":
            body = request.get_json(silent=True) or {}
            updated = update_case(case_id, body, user=g.identity["sub"])
            if not updated:
                return jsonify({"status": "error", "message": "Case not found or invalid update"}), 400
            return jsonify({"status": "success", "data": updated})
        
        case = get_case(case_id)
        if not case:
            return jsonify({"status": "error", "message": "Case not found"}), 404
        return jsonify({"status": "success", "data": case})

    @app.route("/api/alerts", methods=["GET"])
    def api_alerts():
        """Return recent system alerts."""
        limit = min(int(request.args.get("limit", 20)), 50)
        return jsonify({"status": "success", "alerts": get_recent_alerts(limit)})

    @app.route("/api/scan", methods=["POST"])
    def api_scan():
        try:
            body = request.get_json(silent=True) or {}
            image = body.get("image")
            config = body.get("config")
            trivy_output = body.get("trivy_output")

            if not config and not image and not trivy_output:
                return jsonify({"status": "error",
                                "message": "Provide an image, a cloud config or Trivy JSON output to scan."}), 400

            if run_pipeline is None:
                return jsonify({"status": "error", "message": "Pipeline not available"}), 503
            result = run_pipeline(image=image, config=config, trivy_output=trivy_output)
            _save_cache(result)
            add_soc_event("INFO", "Full pipeline scan completed via /api/scan.")
            return jsonify({"status": "completed", "data": result})
        except Exception as exc:
            add_soc_event("WARNING", f"/api/scan server error: {str(exc)}")
            return jsonify({"status": "error", "message": "Internal scan error. Check server logs."}), 500


    # /api/demo removed — system operates on real data only


    @app.route("/api/storage/check", methods=["POST", "OPTIONS"])
    def check_storage():
        print("STORAGE CHECK LIVE VERSION", flush=True)
        if request.method == "OPTIONS":
            return jsonify({}), 200
        try:
            data = request.get_json(silent=True) or {}
            provider = (data.get("provider") or "aws").strip().lower()
            bucket   = (data.get("bucket") or "").strip()

            print(f"[STORAGE CHECK] provider={provider} bucket={bucket}", flush=True)

            if not bucket:
                return jsonify({"public": False, "error": "Missing bucket name", "provider": provider, "bucket": bucket}), 200

            result = check_storage_public(provider, bucket)

            # Ensure these keys are always present for frontend + AI pipeline
            result.setdefault("provider", provider)
            result.setdefault("bucket", bucket)
            result.setdefault("public", False)
            result.setdefault("status", "Unknown")

            print(f"[STORAGE CHECK] result={result}", flush=True)
            return jsonify(result), 200

        except Exception as e:
            print(f"[STORAGE CHECK] UNHANDLED ERROR: {e}", flush=True)
            return jsonify({
                "public": False,
                "error": str(e),
                "status": "Error",
                "provider": "unknown",
                "bucket": ""
            }), 500

    # ── NEW: Raw Config Scan Endpoint ──
    @app.route("/api/scan-config", methods=["POST"])
    def api_scan_config():
        """
        Accept raw cloud configuration code (JSON or YAML),
        analyze for misconfigurations, compliance issues, and generate alerts + remediation.
        """
        try:
            body = request.get_json(silent=True) or {}
            raw_config = body.get("config_text", "")
            config_type = body.get("config_type", "json")  # json or yaml

            if not raw_config or not raw_config.strip():
                return jsonify({"status": "error", "message": "No configuration text provided"}), 400

            # Parse the raw config text
            try:
                if config_type == "yaml":
                    config_data = yaml.safe_load(raw_config)
                else:
                    config_data = json.loads(raw_config)
            except (json.JSONDecodeError, yaml.YAMLError) as e:
                return jsonify({
                    "status": "error",
                    "message": f"Failed to parse {config_type.upper()} configuration: {str(e)}",
                    "alerts": [{
                        "severity": "HIGH",
                        "type": "PARSE_ERROR",
                        "title": f"Invalid {config_type.upper()} Syntax",
                        "message": str(e),
                        "remediation": f"Fix the {config_type.upper()} syntax error at the specified location."
                    }]
                }), 400

            if not isinstance(config_data, dict):
                return jsonify({"status": "error", "message": "Configuration must be a JSON/YAML object (not array or scalar)"}), 400

            log = []
            ts = lambda: datetime.now().strftime("%H:%M:%S")

            log.append(f"[{ts()}] Received raw {config_type.upper()} configuration ({len(raw_config)} chars)")

            log.append(f"[{ts()}] Policy Engine — evaluating raw config...")
            policy_findings = evaluate_with_python(config_data)
            pol_crit = sum(1 for f in policy_findings if f.get("severity") == "CRITICAL")
            log.append(f"[{ts()}] ✓ Policy Engine — {len(policy_findings)} violations ({pol_crit} CRITICAL)")

            log.append(f"[{ts()}] Correlation Engine — analyzing...")
            all_findings = correlate([], policy_findings)
            corr_count = sum(1 for f in all_findings if f.get("source") == "correlation")
            log.append(f"[{ts()}] ✓ Correlation — {corr_count} cross-source findings")

            risk = compute_risk_scores(all_findings)
            log.append(f"[{ts()}] ✓ Risk Scoring — Score: {risk['final_score']} ({risk['category']})")

            remediations = generate_remediations(all_findings)
            log.append(f"[{ts()}] ✓ Remediation — {len(remediations)} fix actions generated")

            enriched = map_compliance(all_findings)
            comp_summary = get_compliance_summary(enriched)
            log.append(f"[{ts()}] ✓ Compliance — Mapped to {comp_summary['frameworks_impacted']} frameworks")

            alerts = []
            for f in enriched:
                sev = f.get("severity", "LOW")
                alert = {
                    "severity": sev,
                    "type": f.get("type", "UNKNOWN"),
                    "title": f.get("title", "Unknown Issue"),
                    "message": f.get("message", f.get("description", "")),
                    "id": f.get("id", ""),
                    "policy": f.get("policy", ""),
                }
                if sev in ("CRITICAL", "HIGH"):
                    alert["alert_level"] = "🚨 CRITICAL ALERT" if sev == "CRITICAL" else "⚠️ HIGH ALERT"
                else:
                    alert["alert_level"] = "ℹ️ INFO"
                alerts.append(alert)

            result = {
                "timestamp": datetime.now().isoformat(),
                "config_type": config_type,
                "config_size": len(raw_config),
                "findings": enriched,
                "risk": risk,
                "remediations": remediations,
                "compliance": comp_summary,
                "alerts": alerts,
                "alert_summary": {
                    "total": len(alerts),
                    "critical": sum(1 for a in alerts if a["severity"] == "CRITICAL"),
                    "high": sum(1 for a in alerts if a["severity"] == "HIGH"),
                    "medium": sum(1 for a in alerts if a["severity"] == "MEDIUM"),
                    "low": sum(1 for a in alerts if a["severity"] == "LOW"),
                },
                "execution_log": log,
            }

            _save_cache(result)
            crit_count = result["alert_summary"]["critical"]
            add_soc_event(
                "WARNING" if crit_count > 0 else "INFO",
                f"Config scan complete: {len(enriched)} findings, {crit_count} critical."
            )
            return jsonify({"status": "completed", "data": result})

        except Exception as exc:
            add_soc_event("WARNING", f"/api/scan-config error: {str(exc)}")
            return jsonify({"status": "error", "message": "Internal config scan error."}), 500

    # ══════════════════════════════════════════════════════════════════
    #  EXTENDED SERVICES — Phase 2-8 (Trivy, OPA, AI, Compliance, DB)
    #  All routes are ADDITIVE — existing routes are not modified.
    # ══════════════════════════════════════════════════════════════════

    from services.trivy_service      import scan_container_image
    from services.opa_service        import evaluate_cloud_config
    from services.ai_service         import analyze_risk
    from services.correlation_service import correlate_all
    from services.compliance_service  import map_findings_to_compliance
    from services import db_service

    @app.route("/api/scan/container", methods=["POST", "OPTIONS"])
    @limiter.limit("10 per minute")
    def api_scan_container():
        """
        Trivy container image scan.
        POST body: { "image": "nginx:latest" }
        Returns real CVE findings via Trivy Server, Trivy CLI, or OSV.dev fallback.
        """
        print("DEPLOY CHECK: NEW VERSION ACTIVE", flush=True)
        if request.method == "OPTIONS":
            return jsonify({}), 200
        body = request.get_json(silent=True) or {}
        image = body.get("image", "").strip()
        if not image:
            return jsonify({"status": "error", "message": "image field is required"}), 400

        result = scan_container_image(image)

        if result.get("status") == "completed":
            # Persist to DB (async-safe, non-blocking)
            try:
                db_service.save_vulnerability_scan(image, result)
            except Exception:
                pass
            add_soc_event("INFO" if result["summary"]["critical"] == 0 else "WARNING",
                          f"Container scan '{image}': {result['summary']['total']} vulns "
                          f"({result['summary']['critical']} critical, {result['summary']['high']} high).")

        return jsonify({"status": result.get("status", "error"), "data": result})

    from services.aws_service import generate_live_cloud_config

    @app.route("/api/scan/cloud", methods=["POST", "OPTIONS"])
    @limiter.limit("20 per minute")
    def api_scan_cloud():
        """
        OPA/built-in cloud configuration policy scan.
        POST body: JSON cloud config (AWS/GCP/Azure resource definitions)
        Returns policy violations mapped to real rules.
        """
        print("CLOUD FIX VERSION 2 ACTIVE", flush=True)
        if request.method == "OPTIONS":
            return jsonify({}), 200
        
        body = request.get_json(silent=True)
        # Auto-fetch AWS if body is empty or not provided
        if not body or not isinstance(body, dict):
            # Live collection uses cloud credentials, so it needs a signed-in analyst.
            from services.auth_service import current_identity, ROLE_ORDER
            ident = current_identity()
            if not ident or ROLE_ORDER.get(ident.get("role"), -1) < ROLE_ORDER["analyst"]:
                return jsonify({"status": "error",
                                "message": "Send a JSON cloud configuration, or sign in as an analyst to scan live AWS."}), 401
            live_config = generate_live_cloud_config()
            if live_config:
                body = live_config
            else:
                return jsonify({"status": "error", "message": "Valid JSON cloud configuration is required."}), 400

        # Limit payload size
        if len(json.dumps(body)) > 256 * 1024:
            return jsonify({"status": "error", "message": "Config payload exceeds 256KB limit"}), 413

        result = evaluate_cloud_config(body)

        if result.get("status") == "completed":
            try:
                db_service.save_cloud_scan("json", result)
            except Exception:
                pass
            add_soc_event("WARNING" if result["summary"]["CRITICAL"] > 0 else "INFO",
                          f"Cloud scan: {result['summary']['total']} violations "
                          f"({result['summary']['CRITICAL']} critical).")

        return jsonify({"violations": result.get("violations", []),
                        "coverage": result.get("coverage", {}),
                        "engine": result.get("engine")})

    @app.route("/api/scan/aws", methods=["POST", "OPTIONS"])
    @limiter.limit("5 per minute")
    @require_role("analyst")
    def api_scan_aws():
        """Explicitly trigger a live AWS scan using local credentials."""
        if request.method == "OPTIONS":
            return jsonify({}), 200
            
        live_config = generate_live_cloud_config()
        if not live_config:
            return jsonify({"status": "error", "state": "not_connected",
                            "message": "AWS is not connected (no credentials on the server)."}), 400
        _load_live_inventory(live_config)
            
        result = evaluate_cloud_config(live_config)
        
        if result.get("status") == "completed":
            try:
                db_service.save_cloud_scan("aws", result)
            except Exception:
                pass
            add_soc_event("WARNING" if result["summary"]["CRITICAL"] > 0 else "INFO",
                          f"Live AWS scan: {result['summary']['total']} violations "
                          f"({result['summary']['CRITICAL']} critical).")

        return jsonify({"status": result.get("status", "error"), "data": result})


    @app.route("/api/analyze/risk", methods=["POST", "OPTIONS"])
    @limiter.limit("10 per minute")
    def api_analyze_risk():
        """
        AI/LLM-powered risk analysis.
        POST body: { "findings": [...], "risk_score": {...} }
        Returns enriched risk narrative, attack vectors, and remediation steps.
        """
        if request.method == "OPTIONS":
            return jsonify({}), 200
        body = request.get_json(silent=True) or {}
        findings   = body.get("findings", [])
        risk_score = body.get("risk_score", {})

        if not isinstance(findings, list):
            return jsonify({"status": "error", "message": "findings must be a list"}), 400

        analysis = analyze_risk(findings, risk_score)
        add_soc_event("INFO", f"AI risk analysis complete: {analysis.get('overall_risk', 'N/A')} risk "
                              f"(engine: {analysis.get('_source', 'unknown')}).")

        return jsonify({"status": "success", "data": analysis})

    @app.route("/api/report/unified", methods=["POST", "OPTIONS"])
    @limiter.limit("10 per minute")
    def api_report_unified():
        """
        Full unified security report combining:
        - Container CVE scan (Trivy)
        - Cloud config policy scan (OPA)
        - AI risk analysis
        - Cross-source correlation
        - Compliance mapping (CIS, NIST, ISO 27001, HIPAA)

        POST body: {
          "image":        "nginx:latest",    // optional
          "cloud_config": {...},             // optional
        }
        """
        if request.method == "OPTIONS":
            return jsonify({}), 200
        body = request.get_json(silent=True) or {}
        image        = body.get("image", "").strip()
        cloud_config = body.get("cloud_config", {})

        # Step 1: Container scan (if image provided)
        container_result = {}
        container_vulns  = []
        if image:
            container_result = scan_container_image(image)
            container_vulns  = container_result.get("vulnerabilities", [])

        # Step 2: Cloud policy scan (if config provided)
        cloud_result    = {}
        policy_violations = []
        if cloud_config and isinstance(cloud_config, dict):
            cloud_result      = evaluate_cloud_config(cloud_config)
            policy_violations = cloud_result.get("violations", [])

        agent_cve_findings = []  # endpoint agent removed; no third stream

        # Step 4: Correlate all streams
        corr_result = correlate_all(
            cve_findings=agent_cve_findings,
            policy_violations=policy_violations,
            container_vulns=container_vulns
        )
        all_findings = corr_result["findings"]
        risk         = corr_result["risk"]

        # Step 5: AI analysis
        ai_analysis = analyze_risk(all_findings, risk)

        # Step 6: Compliance mapping
        compliance = map_findings_to_compliance(all_findings)

        # Step 7: Build unified report
        report = {
            "timestamp":          datetime.now().isoformat(),
            "risk":               risk,
            "ai_analysis":        ai_analysis,
            "compliance":         compliance,
            "correlation_events": corr_result.get("correlation_events", []),
            "stream_counts":      corr_result.get("stream_counts", {}),
            "findings":           all_findings[:100],    # cap for payload size
            "container_scan":     {
                "image":   image,
                "summary": container_result.get("summary", {}),
                "status":  container_result.get("status", "skipped")
            },
            "cloud_scan": {
                "summary": cloud_result.get("summary", {}),
                "status":  cloud_result.get("status", "skipped"),
                "engine":  cloud_result.get("engine", "none")
            },
            "alert_summary": {
                "total":    risk.get("finding_count", 0),
                "critical": sum(1 for f in all_findings if f.get("severity") == "CRITICAL"),
                "high":     sum(1 for f in all_findings if f.get("severity") == "HIGH"),
                "medium":   sum(1 for f in all_findings if f.get("severity") == "MEDIUM"),
                "low":      sum(1 for f in all_findings if f.get("severity") == "LOW"),
            }
        }

        # Persist report
        try:
            db_service.save_risk_report(report)
        except Exception:
            pass

        add_soc_event("WARNING" if risk.get("category") in ("CRITICAL", "HIGH") else "INFO",
                      f"Unified report generated: {risk.get('category', 'N/A')} risk, "
                      f"{risk.get('finding_count', 0)} total findings.")

        return jsonify({"status": "completed", "data": report})

    @app.route("/api/db/health", methods=["GET"])
    def api_db_health():
        """Database connection health check."""
        return jsonify(db_service.health_check())

    # ══════════════════════════════════════════════════════════════════
    #  EXTENDED SERVICES — Alerts, Scheduler
    # ══════════════════════════════════════════════════════════════════

    from services import alert_service
    from services import scheduler_service

    # Start the continuous scanner
    scheduler_service.start_scheduler()

    @app.route("/api/alerts", methods=["GET"])
    def api_get_alerts():
        """Returns the most recent system alerts."""
        return jsonify({"status": "success", "data": alert_service.get_recent_alerts()})

    @app.route("/api/dashboard-summary", methods=["GET"])
    def api_dashboard_summary():
        """Lightweight consolidated endpoint for dashboard telemetry (<100KB)."""
        now = time.time()
        summary = {
            "metrics": {"total_blocked": 0, "attack_rate": 0, "peak_attack_rate": 0, "blocked_ips": []},
            # No scan yet means risk is not evaluated, not "low".
            "risk": None,
            "alerts": [],
            "soc_timeline": [],
        }

        # 2. Metrics
        try:
            active_blocks = []
            all_blocks = BlockedIP.query.all()
            for b in all_blocks[:10]:
                active_blocks.append({
                    "ip": b.ip, 
                    "time_remaining_seconds": max(0, int(b.expires_at - now))
                })
            summary["metrics"] = {
                "total_blocked": len(all_blocks),
                "attack_rate": len([t for t in ATTACK_TRACKER.get("rate_window", []) if now - t < 60]),
                "peak_attack_rate": ATTACK_TRACKER.get("peak_rate", 0),
                "blocked_ips": active_blocks
            }
        except Exception: pass

        # 4. Alerts
        try:
            from services import alert_service
            summary["alerts"] = alert_service.get_recent_alerts()[:10]
        except Exception: pass

        # 5. Cloud findings (last scan from DB)
        try:
            from services import db_service
            last_cloud = db_service.get_last_cloud_scan()
            summary["cloud_findings"] = last_cloud.get("violations", [])[:10] if last_cloud else []
        except Exception:
            summary["cloud_findings"] = []

        # 3. Risk: only from findings a real scan stored in this process.
        try:
            from vulnpipe import store as _vstore
            stored = _vstore.all_findings()
            if stored or summary["cloud_findings"]:
                from risk_engine import compute_risk_scores
                summary["risk"] = compute_risk_scores(
                    [{"severity": f.get("severity"), "id": f.get("vuln_id")} for f in stored]
                    + summary["cloud_findings"])
        except Exception:
            summary["risk"] = None

        summary["soc_timeline"] = SOC_TIMELINE[:10]
        return jsonify({"status": "success", "data": summary})

    # ══════════════════════════════════════════════════════════════════
    #  Remediation workflow (C-05): plan -> approve -> execute -> rollback
    #  Mock executor only. Dry-run by default. No cloud writes.
    # ══════════════════════════════════════════════════════════════════
    from services.remediation_workflow import (RemediationService, RemediationError,
                                               MockExecutor, inventory_from_config)

    # The mock executor starts empty. It is loaded from a live, read-only AWS
    # collection (/api/scan/aws), never from sample files. Changes made on it
    # stay in memory: it is a rehearsal copy, not the cloud account.
    REMEDIATION = RemediationService(MockExecutor({}))
    app.config["REMEDIATION_SERVICE"] = REMEDIATION
    LIVE_CLOUD = {"config": None, "collected_at": None}

    def _load_live_inventory(config):
        LIVE_CLOUD["config"] = config
        LIVE_CLOUD["collected_at"] = datetime.now(timezone.utc).isoformat()
        REMEDIATION.executor.inventory = inventory_from_config(config)

    def _rem_error(e):
        return jsonify({"status": "error", "message": str(e)}), e.code

    @app.route("/api/remediation/inventory", methods=["GET", "OPTIONS"])
    @require_role("analyst")
    def api_remediation_inventory():
        return jsonify({"status": "success", "executor": "mock", "live": False,
                        "source": "live_aws_read_only" if LIVE_CLOUD["collected_at"] else "not_connected",
                        "collected_at": LIVE_CLOUD["collected_at"],
                        "data": REMEDIATION.executor.inventory})

    @app.route("/api/remediation/plans", methods=["GET", "POST", "OPTIONS"])
    @require_role("analyst")
    def api_remediation_plans():
        if request.method == "GET":
            return jsonify({"status": "success", "data": REMEDIATION.list_plans()})
        body = request.get_json(silent=True) or {}
        try:
            plan = REMEDIATION.create_plan(str(body.get("action", "")), str(body.get("resource_id", "")),
                                           actor=g.identity["sub"], finding_id=body.get("finding_id"))
        except RemediationError as e:
            return _rem_error(e)
        add_soc_event("INFO", f"Remediation plan {plan['id']} created by {g.identity['sub']} (pending approval).")
        return jsonify({"status": "success", "data": plan}), 201

    @app.route("/api/remediation/plans/<plan_id>/approve", methods=["POST", "OPTIONS"])
    @require_role("admin")
    def api_remediation_approve(plan_id):
        try:
            plan = REMEDIATION.approve(plan_id, actor=g.identity["sub"])
        except RemediationError as e:
            return _rem_error(e)
        add_soc_event("INFO", f"Remediation plan {plan_id} approved by {g.identity['sub']}.")
        return jsonify({"status": "success", "data": plan})

    @app.route("/api/remediation/plans/<plan_id>/execute", methods=["POST", "OPTIONS"])
    @require_role("admin")
    def api_remediation_execute(plan_id):
        body = request.get_json(silent=True) or {}
        dry_run = body.get("dry_run", True) is not False
        try:
            result = REMEDIATION.execute(plan_id, actor=g.identity["sub"], dry_run=dry_run)
        except RemediationError as e:
            return _rem_error(e)
        if not dry_run:
            add_soc_event("WARNING", f"Remediation plan {plan_id} executed on mock inventory by {g.identity['sub']}: {result['status']}.")
        return jsonify({"status": "success", "data": result})

    @app.route("/api/remediation/plans/<plan_id>/rollback", methods=["POST", "OPTIONS"])
    @require_role("admin")
    def api_remediation_rollback(plan_id):
        try:
            plan = REMEDIATION.rollback(plan_id, actor=g.identity["sub"])
        except RemediationError as e:
            return _rem_error(e)
        add_soc_event("WARNING", f"Remediation plan {plan_id} rolled back by {g.identity['sub']}.")
        return jsonify({"status": "success", "data": plan})

    # ══════════════════════════════════════════════════════════════════
    #  Investigation agent: bounded, read-only tools, drafts plans only
    # ══════════════════════════════════════════════════════════════════
    from agents.investigator import investigate
    from agents import intel as kev_intel

    INVESTIGATIONS = []

    def _read_inventory_resource(kind, name):
        inv = REMEDIATION.executor.inventory
        key = f"{kind}:{name}"
        if key not in inv:
            key = next((k for k, v in inv.items() if k.startswith(kind + ":") and v.get("name") == name), None)
        if not key:
            return {"found": False}
        state = inv[key]
        if kind == "s3_bucket":
            enc = state.get("encryption") or {}
            failing = bool(state.get("public")) or enc.get("enabled") is False
        else:
            failing = any(r.get("cidr") in ("0.0.0.0/0", "::/0") for r in state.get("ingress_rules", []))
        return {"found": True, "resource_id": key.split(":", 1)[1], "still_failing": failing}

    def _draft_plan(action, resource_id, finding_id):
        try:
            return {"plan": REMEDIATION.create_plan(action, resource_id, actor="agent:planner",
                                                    finding_id=finding_id)}
        except RemediationError as e:
            return {"error": str(e)}

    AGENT_SERVICES = {
        "evaluate_cloud_config": lambda config: evaluate_cloud_config(config),
        "scan_container_image": lambda image: scan_container_image(image),
        "read_inventory_resource": _read_inventory_resource,
        "draft_remediation_plan": _draft_plan,
    }
    app.config["AGENT_SERVICES"] = AGENT_SERVICES

    @app.route("/api/investigations", methods=["GET", "POST", "OPTIONS"])
    @require_role("analyst")
    def api_investigations():
        if request.method == "GET":
            return jsonify({"status": "success", "data": INVESTIGATIONS[:20]})
        body = request.get_json(silent=True) or {}
        cloud_config = body.get("cloud_config")
        if cloud_config is None and not body.get("image") and body.get("container_findings") is None:
            # Default: the last live, read-only cloud collection. Never a sample.
            cloud_config = LIVE_CLOUD["config"]
            if cloud_config is None:
                return jsonify({"status": "error", "state": "no_evidence",
                                "message": "No live cloud collection yet. Run a live AWS scan or send a config."}), 409
        if cloud_config is not None and not isinstance(cloud_config, dict):
            return jsonify({"status": "error", "message": "cloud_config must be an object"}), 400
        if len(json.dumps(body)) > 256 * 1024:
            return jsonify({"status": "error", "message": "Payload too large"}), 413
        findings = body.get("container_findings")
        if findings is not None and not isinstance(findings, list):
            return jsonify({"status": "error", "message": "container_findings must be a list"}), 400
        image = str(body.get("image") or "").strip() or None
        case = investigate(AGENT_SERVICES, objective=str(body.get("objective") or "Assess and prioritise risk")[:200],
                           cloud_config=cloud_config, image=image, container_findings=findings,
                           actor=g.identity["sub"])
        INVESTIGATIONS.insert(0, case)
        del INVESTIGATIONS[50:]
        add_soc_event("INFO", f"Investigation {case['id']} finished ({case['stop_reason']}): "
                              f"{case['summary']['findings']} findings, {case['summary']['plans_drafted']} plan(s) drafted.")
        return jsonify({"status": "success", "data": case}), 201

    @app.route("/api/integrations/status", methods=["GET", "OPTIONS"])
    @require_role("analyst")
    def api_integrations_status():
        return jsonify({"status": "success", "data": integrations.integration_status()})

    @app.route("/api/intel/hash/<file_hash>", methods=["GET", "OPTIONS"])
    @limiter.limit("20 per minute")
    @require_role("analyst")
    def api_hash_reputation(file_hash):
        res = integrations.hash_reputation(file_hash.strip())
        return jsonify({"status": res.get("status"), "data": res}), (400 if res.get("status") == "error" else 200)

    # Real-data vulnerability pipeline (Docker discovery, scanners, LangGraph, VEX)
    from vulnpipe.api import bp as vuln_bp
    app.register_blueprint(vuln_bp)

    @app.route("/api/intel/kev/status", methods=["GET"])
    def api_kev_status():
        return jsonify({"status": "success", "data": kev_intel.kev_status()})

    return app

if __name__ == "__main__":
    app = create_app()
    app.run(host=os.environ.get("HOST", "127.0.0.1"), port=int(os.environ.get("PORT", "5000")),
            debug=os.environ.get("FLASK_DEBUG", "0") == "1")
