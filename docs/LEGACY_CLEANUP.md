# Legacy root files removed

Removed on 2026-12-09 in branch `claude/remove-legacy-root-scripts`. The last commit that still has them is `318ecf8`; restore any of them with `git checkout 318ecf8 -- <file>`.

Each file was last changed on 2026-05-01, before the current backend and frontend layout. A `git grep` for each file name found references only from other files in this list.

| File | Size (bytes) | What it was |
| --- | --- | --- |
| `add_bucket.py` | 2761 | One-off script that patched the old monolithic app or dashboard |
| `add_cloud_css_js.py` | 4776 | One-off script that patched the old monolithic app or dashboard |
| `add_hunt_model.py` | 1061 | One-off script that patched the old monolithic app or dashboard |
| `apply_ui_fixes.py` | 4305 | One-off script that patched the old monolithic app or dashboard |
| `check_ai.py` | 200 | One-off diagnostic script |
| `check_events.py` | 195 | One-off diagnostic script |
| `check_hunt.py` | 197 | One-off diagnostic script |
| `check_nav.py` | 166 | One-off diagnostic script |
| `check_status.py` | 195 | One-off diagnostic script |
| `extract_cspm.py` | 1734 | One-off script that patched the old monolithic app or dashboard |
| `extract_panels.py` | 1185 | One-off script that patched the old monolithic app or dashboard |
| `fix.py` | 442 | One-off script that patched the old monolithic app or dashboard |
| `fix_app_indentation.py` | 1175 | One-off script that patched the old monolithic app or dashboard |
| `fix_hunt.py` | 2828 | One-off script that patched the old monolithic app or dashboard |
| `fix_hunt_indent.py` | 685 | One-off script that patched the old monolithic app or dashboard |
| `fix_indent.py` | 562 | One-off script that patched the old monolithic app or dashboard |
| `fix_indent2.py` | 428 | One-off script that patched the old monolithic app or dashboard |
| `fix_js_endpoints.py` | 360 | One-off script that patched the old monolithic app or dashboard |
| `fix_quotes.py` | 255 | One-off script that patched the old monolithic app or dashboard |
| `fix_reqs.py` | 372 | One-off script that patched the old monolithic app or dashboard |
| `inject_real_data.py` | 3995 | One-off script that patched the old monolithic app or dashboard |
| `list_endpoints.py` | 178 | One-off diagnostic script |
| `merge_ui.py` | 6220 | One-off script that patched the old monolithic app or dashboard |
| `old_app.py` | 106088 | Copy of the pre-redesign app or UI |
| `old_dashboard.js` | 150212 | Copy of the pre-redesign app or UI |
| `old_dashboard_utf8.js` | 75611 | Copy of the pre-redesign app or UI |
| `old_index.html` | 67476 | Copy of the pre-redesign app or UI |
| `old_main.txt` | 0 | Copy of the pre-redesign app or UI |
| `old_style.css` | 73576 | Copy of the pre-redesign app or UI |
| `panels.html` | 1449 | Copy of the pre-redesign app or UI |
| `rebuild_ui.py` | 10991 | One-off script that patched the old monolithic app or dashboard |
| `remove_dupes.py` | 1126 | One-off script that patched the old monolithic app or dashboard |
| `restore_app_endpoints.py` | 1218 | One-off script that patched the old monolithic app or dashboard |
| `restore_app_endpoints_fix.py` | 1197 | One-off script that patched the old monolithic app or dashboard |
| `restore_cspm.py` | 2080 | One-off script that patched the old monolithic app or dashboard |
| `upgrade_hunt.py` | 3063 | One-off script that patched the old monolithic app or dashboard |
| `instance/cloudshield.db` | 36864 | Empty SQLite file (5 empty tables) from a run at the repo root; Flask creates it at runtime |
