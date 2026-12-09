# CVE observatory

The observatory shows public intelligence for the CVEs that are open in your scanned images.
Page: `#/observatory` (overview) and `#/observatory/CVE-YYYY-NNNN` (CVE workspace).

## Scope

* **Detected CVEs only.** A CVE is fetched only when a stored, open finding names it (as its id or an alias).
  The global CVE catalogue (over 300,000 records) is **not ingested**. No number on the page is a global statistic,
  and the page says so.
* **Only public CVE ids leave the server.** Image names, package lists, file paths and code are never sent to a source.
* **Missing is shown as missing.** A record that was not fetched, an unscored EPSS id or an unloaded KEV catalogue is
  shown as such, never as zero, "not exploited" or "not affected".

## Sources

| Source | What it gives | Licence | Refresh |
|---|---|---|---|
| [CVE List V5](https://github.com/CVEProject/cvelistV5) (CVE Program) | Record state, dates, CNA description, affected products, CVSS, CWE, references | [CVE Terms of Use](https://www.cve.org/Legal/TermsOfUse) | Per detected CVE, at most once a day, with `If-None-Match` |
| [CISA Vulnrichment](https://github.com/cisagov/vulnrichment) | SSVC decision points, KEV flag, CWE and CVSS where CISA added them (the `CISA-ADP` container inside the same record) | CC0 1.0 | Same fetch as the CVE record |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Known exploitation, date added, required action, due date | CC0 1.0 ([cisagov/kev-data](https://github.com/cisagov/kev-data)) | Whole catalogue when older than 3 days; falls back to CISA's GitHub copy when cisa.gov does not answer |
| [FIRST EPSS](https://www.first.org/epss) | Probability of exploitation activity in the next 30 days, and its percentile | FIRST EPSS usage agreement (attribution requested) | Per detected CVE, once a day, 50 ids per request |
| [MITRE CWE](https://cwe.mitre.org) | Weakness ids and names, as written in each CVE record | [CWE Terms of Use](https://cwe.mitre.org/about/termsofuse.html) | With the CVE record |

Notices shown in the app: CVE records are copyright The MITRE Corporation, used under the CVE Terms of Use.
CWE is a trademark of The MITRE Corporation. Use of KEV data does not imply endorsement by CISA or DHS. See EPSS at https://www.first.org/epss.

## How a fetch works

`POST /api/intel/cves/refresh` (analyst; at most once every 5 minutes) runs `vulnpipe.cve_intel.refresh()`:

1. Collect detected CVE ids from open findings.
2. Pick those never fetched or fetched more than a day ago, oldest first, at most 120 per call (the rest wait for the next call).
3. Fetch each record with a conditional request. A 304 or an identical SHA-256 only updates `fetched_at`.
4. Check the record is a `CVE_RECORD` for the requested id; anything else is quarantined (not stored).
5. Normalise: keep every CVSS value, CWE and reference **with the source that gave it** (the CNA or each ADP). No source overwrites another.
   Rejected records keep their state and rejection reason.
6. Fetch EPSS for the same ids in batches of 50. Ids FIRST does not score are stored as `scored: false`.
7. Refresh the KEV catalogue if it is stale.

A failed source keeps the stored copy and records the error on the source registry (`GET /api/intel/sources`).
The scheduled scan workflow calls the same endpoint once after its imports (`push_to_render.py --enrich-only`).

Raw records are not stored. Each stored record keeps the source URL, ETag, SHA-256 of the raw bytes, the record's own
`dateUpdated` and when it was fetched, so the exact input can be fetched again and compared.

## Priority tiers (rule-based)

Each CVE gets one tier and the list of facts that set it. There is no hidden score.

| Tier | Rule |
|---|---|
| Act now | Exploitation is confirmed (CISA KEV, or CISA SSVC exploitation = active) and the CVE is open in at least one of your images |
| High | SSVC exploitation = poc, or EPSS percentile at least 0.95, or a CVSS base score of 9.0 or more from any source |
| Medium | A CVSS base score of 7.0 or more from any source, or a scanner rated it high or critical |
| Low | Evidence exists and none of the rules above match |
| Insufficient evidence | No CVE record, no EPSS score and no scanner severity yet |

The tiers rank what to look at first. They are not a statement that a CVE is exploitable in your images:
reachability is still not analysed, and VEX status still comes only from the agent and an admin review.

## CVE workspace

For one CVE: why the tier, the findings that name it in your images (package, installed and fixed versions, scanner
severities, VEX status, agent case), recommended actions derived from fixed versions and the KEV required action,
exploitation signals (KEV, SSVC, EPSS), scores by source with disagreements flagged, CWE, the CNA's description and
affected list, references, and provenance. **Assess** opens an agent case limited to this CVE in one image
(`POST /api/vuln/investigations` with `vuln_id`).

## Atlas modes

The vulnerability atlas gained four groupings that read the same stored intelligence: Published (record year), CWE,
Exploitation (KEV, SSVC active, SSVC PoC, EPSS top 5%, no signal, not fetched) and Priority.

## Proposed, not built

* Global catalogue ingestion (CVE List V5 bulk, deltas) and global statistics, kept separate from detected CVEs.
* NVD API 2.0 scores and CPE configurations, OSV and GitHub Security Advisories as further score sources.
* The full CWE hierarchy (weakness atlas) from the CWE XML.
* The rest of the NetraShield plan: organisations, security programs, public reports, ThreatAtlas, MCP server.
  Each source needs a licence and terms review before it is used.
