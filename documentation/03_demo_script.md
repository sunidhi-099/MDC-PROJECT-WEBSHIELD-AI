# 10-minute demonstration script

**Before the demo:** run your own lab (Juice Shop and/or DVWA) and do a full dry run; train the model; have one finished scan + report ready as a fallback. Only scan targets you own.

| Min | Do | Say |
|---|---|---|
| 0:00 | Landing page → Register/login | "WebShield AI is a defensive scanner: nothing is tested without authorization." |
| 1:00 | Add target (tick the confirmation box). Try `http://169.254.169.254` first | "SSRF guard: metadata and internal addresses are refused before any request." |
| 2:00 | Target page: show token + verify (or attestation for the lab) | "Ownership check; attestation is audited and can be disabled in production." |
| 3:00 | Scan configuration: standard profile, show limits | "Rate limit, depth, page and duration caps; the server clamps whatever I type." |
| 3:30 | Start scan → live progress + agent log | "9 LangGraph nodes. Watch select_checks: it lists what it chose and what it skipped, and why." |
| 5:00 | Cancel a second scan mid-way (show log "cancelled") | "Cancel flips a DB flag; the client stops before the next request." |
| 5:30 | Assets page | "Real crawl: pages, forms, parameters. External links were counted, not visited. JS limitation is reported honestly." |
| 6:30 | Findings → open a *confirmed* SQLi/XSS and a *potential* one | "Confirmed means differential evidence; potential means heuristic. A generic 500 is never confirmed." |
| 7:30 | AI risk analysis | "Random Forest on **synthetic** data: accuracy 0.85 vs 0.49 baseline. It's decision support; rule severity wins; disagreements are flagged." |
| 8:30 | Generate report → download PDF, open JSON | "Executive summary, methodology, evidence, remediation, limitations. Secrets are redacted." |
| 9:30 | Dashboard | "All numbers come from the database." Close with limitations and future scope. |

**Backup plan:** if the network fails, open the pre-generated report and the test run (`pytest` output).
