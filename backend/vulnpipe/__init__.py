"""
Real-data vulnerability pipeline for CloudShield.

  docker_collector  read-only Docker discovery through a fixed command allow-list
  scanners          Trivy, Syft and Grype adapters (fixed argv, no shell, timeouts)
  store             assets, scan runs, hashed raw evidence and normalised findings
  advisories        public advisory research by exact id (OSV, CISA KEV, FIRST EPSS)
  policy            deny-by-default tool policy for the investigation agents
  graph             LangGraph investigation: supervisor + specialist nodes
  vex               conservative OpenVEX candidates and a validator
  trace             hash-chained case events for traceback

Nothing here invents assets, packages, CVEs or results. When a tool, daemon or
feed is missing the state says so (not_connected, scanner_unavailable, ...).
"""
