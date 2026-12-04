# WebShield AI — Project Report

## 1. Project Abstract
WebShield AI is a web-based, defensive vulnerability assessment platform. A user registers, adds a website, proves they are authorized to test it, and starts a scan. A scope-locked crawler maps the site; an agentic workflow (LangGraph) selects only the safe checks relevant to what was found (SQL injection, reflected XSS, security headers, cookies, transport security, directory listing, information disclosure); every finding carries evidence, CWE/OWASP mapping and a verification status; a Random-Forest model trained on synthetic data gives a decision-support risk estimate; and a PDF/JSON report is produced. Safety is built in: SSRF protection, DNS-rebinding revalidation, strict scope, rate and time limits, and cancellation.

## 2. Problem Statement
Web applications are attacked mainly through injection, broken configuration and weak transport/cookie settings (OWASP Top 10). Manual testing is slow and powerful scanners are complex and unsafe to misuse. Students and small teams need a scanner that is (a) easy to run, (b) safe by design — it must refuse unauthorized or internal targets and never be usable as an SSRF proxy, (c) honest about what is *confirmed* versus *potential*, and (d) explainable.

## 3. Objectives
1. Build a real crawler and real, non-destructive checks (no fake results).
2. Enforce authorization, scope, SSRF and rate/time limits on every request.
3. Use an agentic workflow that chooses checks from the discovered attack surface and logs every decision.
4. Classify risk with an ML model, clearly labelled as synthetic-data decision support.
5. Deliver a professional dashboard, REST API and PDF/JSON reports, deployable on the internet.

## 4. Literature Review
No academic papers are cited because none were verified for this report; the review is based on established public tools and standards (see References).
* **OWASP Top 10 (2021)** ranks Injection (A03) and Security Misconfiguration (A05) among the most common risk categories — the focus of this project.
* **OWASP ZAP and Burp Suite** are full intercepting-proxy platforms with spider and active scanners: powerful but heavy and unrestricted by design.
* **Nikto** checks servers for dangerous files and outdated software with large signature lists, mostly passive pattern matching.
* **sqlmap** automates SQL injection *exploitation* (including data extraction) — far beyond this project's non-destructive scope.
* **OWASP SSRF Prevention Cheat Sheet** informs our URL/IP validation and re-resolution.
* **Agentic AI frameworks (LangGraph)** model multi-step LLM or tool workflows as state graphs with conditional edges, which suits an auditable scan pipeline.
Gap addressed: a small, auditable scanner whose *safety controls and honesty about evidence* are first-class features, with an agentic decision layer that is optional-LLM and deterministic by default.

## 5. Existing System
Existing scanners either need manual configuration and expertise, run unrestricted, or report every pattern match as a "vulnerability", producing false positives. Many provide no authorization workflow and can be pointed at internal IPs.

## 6. Proposed System
A pipeline: Validate → Authorize/Scope → Crawl → Select checks → Execute → Normalize → ML classify → Prioritize → Report. Differentiators: authorization gate, SafeHTTPClient chokepoint, five verification statuses, evidence redaction, optional LLM, deterministic fallback.

## 7. System Requirements
**Hardware:** 2 GB RAM, any x86-64/ARM CPU. **Software:** Python 3.11+, a modern browser, Git; optional Docker for lab targets. **Network:** outbound HTTP/HTTPS from the server to the target.

## 8. Functional Requirements
FR1 register/login/logout, per-user data. FR2 add/verify/remove targets, scope settings. FR3 crawl with depth/page limits, robots.txt, form/param discovery. FR4 SQLi, XSS, header, cookie, transport, directory-listing, disclosure checks. FR5 agentic selection of checks. FR6 ML severity classification with status. FR7 scan queue, progress, logs, cancel. FR8 dashboard from DB values. FR9 PDF + JSON reports. FR10 REST API.

## 9. Non-Functional Requirements
Security (CSRF, hashed passwords, SSRF/scope controls, redaction, security headers), reliability (timeouts, failure recovery, safe error handling), performance (non-blocking scans, bounded budgets), usability (responsive dark UI, accessible forms), portability (SQLite/PostgreSQL), testability (injectable DNS/HTTP).

## 10. System Architecture
```mermaid
flowchart LR
  B[Browser] --> F[Flask app\nroutes + REST API]
  F --> DB[(SQLite / PostgreSQL)]
  F --> Q[ScanManager\nthread pool]
  Q --> WF[LangGraph workflow\n9 nodes]
  WF --> SC[SafeHTTPClient\nscope + SSRF + limits]
  SC --> T[(Authorized target)]
  WF --> CR[Crawler] --> SC
  WF --> CH[Check modules] --> SC
  WF --> ML[Risk model\njoblib]
  F --> RG[Report generator\nPDF / JSON]
```

## 11. Data Flow Diagram
```mermaid
flowchart TD
  U[User] -->|URL + confirmation| V[Validate & authorize]
  V -->|target record| DB[(Database)]
  U -->|start scan| S[Scan job]
  S --> C[Crawler] -->|assets| DB
  C --> A[Agent selects checks]
  A --> X[Safe checks] -->|raw findings| N[Normalize + redact]
  N --> M[ML classify] --> P[Prioritize] -->|findings, logs| DB
  DB --> R[Report] -->|PDF/JSON| U
```

## 12. Use Case Diagram
```mermaid
flowchart LR
  user((User)) --> UC1[Register / Login]
  user --> UC2[Add & verify target]
  user --> UC3[Configure & start scan]
  user --> UC4[Cancel scan]
  user --> UC5[View assets / findings / risk]
  user --> UC6[Triage false positives]
  user --> UC7[Generate & download report]
  admin((Admin)) --> UC8[View all scans & reports]
```

## 13. ER Diagram
```mermaid
erDiagram
  USER ||--o{ AUTHORIZED_TARGET : owns
  USER ||--o{ SCAN_JOB : starts
  AUTHORIZED_TARGET ||--o{ SCAN_JOB : scanned_by
  SCAN_JOB ||--|| SCAN_CONFIGURATION : has
  SCAN_JOB ||--o{ DISCOVERED_ASSET : discovers
  SCAN_JOB ||--o{ VULNERABILITY_FINDING : produces
  SCAN_JOB ||--o{ AGENT_EXECUTION_LOG : logs
  SCAN_JOB ||--o{ GENERATED_REPORT : reports
  VULNERABILITY_FINDING ||--o| ML_CLASSIFICATION : classified_by
```

## 14. Sequence Diagram
```mermaid
sequenceDiagram
  participant U as User
  participant F as Flask
  participant W as Worker thread
  participant G as Workflow
  participant H as SafeHTTPClient
  participant T as Target
  U->>F: POST /api/v1/scans
  F->>F: authorized? limits clamped?
  F-->>U: 202 queued
  F->>W: submit(scan_id)
  W->>G: run_workflow
  G->>H: crawl / checks
  H->>H: scope + DNS/SSRF + budget + cancel check
  H->>T: HTTP request
  G-->>W: structured result
  W->>F: findings, logs saved
  U->>F: poll status (2 s)
```

## 15. Module Descriptions
* **security/** `validate_url` (scheme, credentials, ports, DNS, IP ranges), `Scope`, `SafeHTTPClient`, redaction.
* **crawler/** BFS crawler with visited set, per-path variant cap, robots.txt, form/parameter extraction, JS-heavy detection.
* **scanner/** `BaseCheck`; `sqli`, `xss`, `misconfig` (headers, cookies, transport, directory listing, disclosure).
* **agents/** state, nodes, routing, optional LLM summary.
* **ml/** synthetic dataset, pipeline, metrics, `RiskClassifier`.
* **reports/** report dict → JSON and ReportLab PDF.
* **services/** shared business logic, background runner, rate limiter.
* **routes/** HTML pages and `/api/v1`.

## 16. Algorithms
**SSRF guard:** parse → reject bad scheme/credentials/port → resolve *all* A/AAAA records → every IP must be globally routable (lab mode relaxes private ranges only) → re-resolve on every request and every redirect hop → after connecting, verify the peer IP.
**BFS crawl:** queue of (url, depth); skip visited/out-of-scope/robots-disallowed; fetch via SafeHTTPClient; parse links/forms; enqueue in-scope links while depth < limit and pages < limit.
**SQLi differential:** baseline vs `'` vs `''`. DB-specific error with `'` but not `''` ⇒ *confirmed*; error only ⇒ *potential*; generic 500 only ⇒ low-confidence *potential* or nothing.
**XSS marker analysis:** send unique inert marker, then inert structural probes; parse the response like a browser; new element/attribute created ⇒ *confirmed unencoded injection*; encoded reflection ⇒ *informational*.
**Priority score:** `severity_weight × (0.5+0.5×confidence) × validation_multiplier (+0.5 if ML says higher)`.

## 17. Technology Stack
Python, Flask (+Blueprints), Flask-SQLAlchemy/SQLAlchemy, Flask-Login, Flask-WTF (CSRF), SQLite/PostgreSQL, Requests, BeautifulSoup, scikit-learn, pandas, NumPy, joblib, LangGraph, ReportLab, Bootstrap 5, Chart.js, Gunicorn, pytest, Render.

## 18. Implementation Details
Everything that touches the network goes through `SafeHTTPClient`, which makes security *structural* rather than per-check: even a buggy check cannot leave scope. Scans run in a `ThreadPoolExecutor`; the worker polls a `cancel_requested` DB column (≈1 s) so cancel works across processes. Evidence is redacted (tokens, e-mails, cookie values never stored). Reports are stored in the database (survive ephemeral disks).

## 19. Testing Methodology
Unit and integration tests with an in-memory fake vulnerable website mounted as a `requests` transport adapter, so the real client code runs without any network. DNS is injectable to simulate rebinding. Web tests use the Flask test client. Lab integration tests (Juice Shop/DVWA) are separate and opt-in via `WEBSHIELD_LAB_URL`.

## 20. Results
*Measured in the build environment (not estimated):*
* Test run: **67 passed, 4 skipped** (skips = web tests and real-LangGraph test, which need packages not installable there; integration tests need a lab).
* ML (synthetic data, 3,989 rows, 25 % held-out test set of 998): **accuracy 0.850** (majority-class baseline 0.494), macro precision 0.832, macro recall 0.833, macro F1 0.831. Per class F1: low 0.904, medium 0.804, high 0.765, critical 0.852. Confusion matrix (rows true / cols predicted; low, medium, high, critical): `[442,51,0,0] [43,292,30,0] [0,18,91,3] [0,0,5,23]`. Errors are between adjacent classes, as expected from label noise.
* Against the controlled fake site, the engine confirmed the planted SQL injection and reflected XSS, ignored a generic 500 and an HTML-escaped reflection, never contacted the out-of-scope link or the robots-disallowed path, and redacted planted secrets from all outputs.
* **Not yet measured:** results against real Juice Shop/DVWA instances and on the deployed server — run them before your viva and add the numbers here.

## 21. Limitations
No JavaScript rendering; XSS verified by parsing not browser execution; unauthenticated scanning only; POST forms skipped; heuristic findings need manual confirmation; synthetic-data ML measures a rule, not reality; single-worker job model; attestation-based authorization relies on user honesty (audited); automated scanning cannot prove absence of vulnerabilities.

## 22. Future Scope
Headless-browser crawling (Playwright) for SPAs; authenticated scanning with user-supplied sessions; DOM-XSS and CSRF checks; CVE fingerprinting; Redis/RQ job queue for scale-out; real labelled data for the ML model; DNS-TXT ownership verification; SARIF/CI integration.

## 23. Conclusion
WebShield AI shows that a scanner can be useful *and* safe: authorization and scope are enforced structurally, findings are graded by evidence, the agent's decisions are logged, and the ML component is honestly scoped as decision support.

## 24. References
1. OWASP Top 10:2021 — https://owasp.org/Top10/
2. OWASP Web Security Testing Guide — https://owasp.org/www-project-web-security-testing-guide/
3. OWASP SSRF Prevention Cheat Sheet — https://cheatsheetseries.owasp.org/
4. MITRE CWE — https://cwe.mitre.org/
5. OWASP Juice Shop — https://owasp.org/www-project-juice-shop/ ; DVWA — https://github.com/digininja/DVWA
6. Flask — https://flask.palletsprojects.com/ ; SQLAlchemy — https://www.sqlalchemy.org/
7. scikit-learn — https://scikit-learn.org/ ; LangGraph — https://langchain-ai.github.io/langgraph/
8. ReportLab — https://docs.reportlab.com/ ; Render docs — https://render.com/docs
