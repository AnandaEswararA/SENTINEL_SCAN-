========================================================================
  SECUREPAGE - INTELLIGENT WEBSITE SECURITY ASSESSMENT &
                        PERFORMANCE ANALYZER
========================================================================

SecurePage is a cybersecurity-focused website assessment platform that
evaluates SSL/TLS configuration, OWASP HTTP security headers, cookie
attribute hygiene, web technology indicators, and non-destructive
misconfigurations, alongside supporting Google Lighthouse 12.8.2
performance auditing.

ETHICAL USE NOTICE:
Only analyze websites that you own or have explicit authorization to
assess. SecurePage performs passive, non-destructive HTTP/TLS analysis
only and never attempts exploitation or credential/session capture.

========================================================================
1. SYSTEM ARCHITECTURE
========================================================================

  Browser Dashboard (public/index.html, styles.css, app.js)
         |  HTTPS / Same-Origin JSON + AbortController Cancellation
         v
  Express API Server (server.js) + IP Rate Limiter + CORS Allowlist
         |
         +--> SSRF & DNS-Rebinding Validator (src/security/url-validator.js)
         |      -> Blocks localhost, RFC1918, loopback, link-local,
         |         metadata IPs, non-HTTP(S) schemes; revalidates redirects
         |         and pins resolved IPs on socket connect.
         |
         +--> Security Assessment Engine (src/security/)
         |      - Module A/F: Config & Misconfiguration Scanner
         |      - Module B:   OWASP HTTP Security Header Analyzer
         |      - Module C:   SSL/TLS Certificate & Redirect Inspector
         |      - Module D:   Cookie Attribute Analyzer (Values Redacted)
         |      - Module E:   Technology Fingerprinting & Version Hints
         |      - Module G:   Rule-Based Risk Scoring + Remediation KB
         |      - Scan Comparator (New / Resolved / Unchanged / Delta)
         |
         +--> Supporting Performance Engine (Google Lighthouse 12.8.2)
         |      - Mobile & Desktop presets, official ESM renderer, JSON/HTML
         |
         +--> Report Generators (src/reports/)
         |      - Executive Security HTML Report & PDF 1.4 Report
         |
         +--> Normalized MySQL Repository (src/db/scans-repo.js + db/schema.sql)
                - users, websites, scans, security_findings, ssl_results,
                  header_results, cookie_results, performance_results,
                  scan_comparisons (with session-memory demo fallback)

========================================================================
2. FOLDER STRUCTURE
========================================================================

- server.js                              Express server & API endpoints
- package.json                           Scripts & dependencies
- .env.example                           Environment variable template
- Dockerfile / docker-compose.yml        Containerized App + MySQL 8.0
- db/schema.sql                          Normalized MySQL schema
- db/demo-seed.sql                       Optional MySQL demo seed script
- sample-security-report.html            Sample exported Security HTML report
- src/
  - security/
    - url-validator.js                   SSRF & DNS rebinding protection
    - ssl-analyzer.js                    Module C: SSL/TLS analyzer
    - headers-analyzer.js                Module B: OWASP headers analyzer
    - cookies-analyzer.js                Module D: Cookie attribute analyzer
    - tech-detector.js                   Module E: Technology fingerprinting
    - misconfig-detector.js              Module F: Misconfiguration checks
    - remediation.js                     Rule-based remediation assistant
    - risk-scorer.js                     Module G: 0-100 risk scoring
    - combined-risk.js                   Separate 3-score combined risk summary
    - scan-comparator.js                 Scan diff & improvement analyzer
    - index.js                           Security orchestrator
  - threat-intel/
    - local-intel.js                     Offline file-based Threat Intel engine
    - file-scanner.js                    Offline static file malware scanner
    - virustotal.js                      Optional VirusTotal API v3 client
    - index.js                           Threat Intel coordinator
- data/threat-intel/
  - malicious-domains.json               Local malicious/phishing indicator feed
  - suspicious-patterns.json             URL path, homograph, TLD & port rules
  - trusted-domains.json                 Reference baseline domains
  - custom-blocklist.json                Analyst-managed local IOC blocklist
  - malware-hashes.json                  Local SHA-256 & MD5 malware hash feed
  - reports/
    - security-report-generator.js       HTML Security Audit Report
    - pdf-generator.js                   PDF 1.4 Security Audit Report
  - db/scans-repo.js                     MySQL CRUD + Findings Explorer
  - utils/rate-limiter.js                Per-IP rate limiting middleware
- public/
  - index.html                           SecurePage white-theme dashboard
  - styles.css                           Dashboard & Threat Intel UI styles
  - app.js                               Frontend controller & visualizations
- test/*.test.js                         Automated unit & integration tests

========================================================================
3. INSTALLATION & RUNNING
========================================================================

Local Setup:
1. Copy environment template:
   copy .env.example .env      (Windows)
   cp .env.example .env        (Linux/macOS)
2. Install dependencies:
   npm install
3. (Optional) Customize Local Threat Intelligence Feeds (No API key needed):
   Threat Intelligence works 100% offline using JSON feeds in
   data/threat-intel/ (malicious-domains.json, suspicious-patterns.json,
   trusted-domains.json, custom-blocklist.json). You can also add custom
   domain IOCs directly in the dashboard UI.
   (Optional: set VIRUSTOTAL_API_KEY in .env only if you also want
   external VirusTotal API v3 enrichment.)
4. (Optional) Initialize MySQL schema:
   mysql -u root -p < db/schema.sql
5. Start SecurePage:
   npm start
6. Open http://localhost:3000

Docker Compose Setup (App + MySQL 8.0):
   docker compose up --build

========================================================================
4. API ENDPOINTS
========================================================================

- GET  /api/analyze?url=<URL>&strategy=mobile|desktop&prewarm=0|1
  Combined security assessment + Google Lighthouse audit. Supports
  AbortController cancellation.

- GET  /api/security?url=<URL>
  Standalone passive security assessment + VirusTotal lookup.

- GET  /api/threat-intel?url=<URL>&refresh=0|1
  Runs local file-based threat intelligence (plus optional VirusTotal
  enrichment if VIRUSTOTAL_API_KEY is set).

- GET  /api/threat-intel/feeds
- POST /api/threat-intel/indicators
- DELETE /api/threat-intel/indicators/:domain
  Inspect and manage local custom-blocklist.json threat indicators.

- POST /api/threat-intel/scan
  Body: { url, confirmShare: true }. Explicitly submits a non-sensitive
  public URL to VirusTotal POST /api/v3/urls with duplicate-submit cooldown.

- POST /api/scan-file
  Accepts raw application/octet-stream (with X-File-Name header) or JSON
  { filename, contentBase64 } up to 10 MB. Scans the uploaded file in memory
  against 5 local static engines (malware hashes, signature/webshell patterns,
  magic-byte vs extension spoofing, Shannon entropy, and PDF active content)
  with zero external API calls and returns Malicious / Suspicious / Clean.

- GET  /api/threat-intel/analysis/:id?url=<URL>
  Retrieves VirusTotal analysis status (queued / in-progress / completed).

- GET  /api/findings?severity=&category=&website=&status=&date=
  Filterable Security Findings Explorer query.

- GET  /api/compare?baseId=<ID>&targetId=<ID>
  Compares two scans (new, resolved, unchanged findings, score delta).

- GET  /api/history?limit=30&offset=0&website=
- GET  /api/history/:id
- DELETE /api/history/:id
  Scan history retrieval and deletion.

- POST /api/reports/security-html
- POST /api/reports/security-pdf
  Generate downloadable Security Assessment HTML and PDF reports.

- POST /api/export-html
  Generate official standalone Google Lighthouse HTML report.

- GET  /api/health
  Returns server status, active scan count, and MySQL connection state.

========================================================================
5. AUTOMATED TESTING
========================================================================

Run all automated tests:
   npm test

========================================================================
6. KNOWN LIMITATIONS & FUTURE ENHANCEMENTS
========================================================================

Limitations:
- Checks are strictly passive and configuration-focused; a high score
  does not prove an application is free of code-level vulnerabilities
  such as injection, broken access control, or business-logic flaws.
- Missing security headers indicate missing defense-in-depth hardening,
  not verified exploits.
- Technology fingerprinting relies on observable HTTP/HTML hints.
- Lab performance timings reflect local/container hardware & network.

Future Enhancements:
- Authenticated analyst accounts & role-based access control (using the
  `users` table already defined in db/schema.sql).
- Scheduled recurring scans with email/webhook alerting on regressions.
- Subresource Integrity (SRI) and DNSSEC / CAA record verification.
========================================================================
