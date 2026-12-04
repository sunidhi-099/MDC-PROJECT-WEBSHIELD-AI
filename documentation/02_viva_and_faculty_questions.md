# Viva & faculty questions (with short answers)

**Q1. What problem does WebShield AI solve?** Safe, automated, explainable web vulnerability assessment of *authorized* sites, with honest evidence levels.

**Q2. How do you make sure it's not misused?** Authorization gate (token verification or audited attestation), strict host/subdomain scope on every request and redirect, SSRF protection, rate/time/request limits, cancellation, non-destructive probes only.

**Q3. What is SSRF and how do you stop it?** Server-Side Request Forgery: tricking a server into requesting internal resources (e.g. cloud metadata `169.254.169.254`). We resolve DNS ourselves, require every IP to be globally routable, block internal hostnames, re-resolve on every request/redirect, and check the connected peer IP (`netguard.py`, `safe_http.py`).

**Q4. What is DNS rebinding?** A domain answers with a public IP first and a private IP later. We revalidate on each request and verify the peer IP after connecting. Tested in `test_dns_rebinding_revalidated_each_request`.

**Q5. How does a redirect bypass scope, and how do you stop it?** A site could 302 you to another domain. We follow redirects manually; an out-of-scope `Location` is not followed and is reported.

**Q6. How do you detect SQL injection without exploiting?** Baseline vs `'` vs `''`; DB-specific error present only with the single quote ⇒ confirmed. No UNION/time-based/data extraction.

**Q7. Why might a "confirmed" finding still be wrong?** Confirmed = the described differential was observed; it isn't a full exploit. A WAF or custom error page could mimic it; humans can mark *false positive*.

**Q8. How is XSS detected without running JS?** Inert markers + parsing the HTML like a browser: if our probe becomes a real element/attribute, output isn't encoded. Execution in a browser isn't demonstrated — a stated limitation.

**Q9. Is it really "agentic"?** It's a LangGraph state machine whose check-selection node decides from observed attack surface, handles failures and logs decisions. The policy is deterministic; an LLM is optional and only rewrites the summary. I don't claim autonomous reasoning.

**Q10. Why LangGraph?** Explicit state, nodes, conditional edges → auditable pipeline. Fallback sequential runner exists if it's unavailable.

**Q11. Which ML model and why?** Random Forest: handles mixed categorical/numeric features, robust, little tuning, gives probabilities.

**Q12. Your training data is synthetic — isn't that meaningless?** It is limited: the model learns our scoring rule (documented), so 85 % accuracy shows it learned the rule, not real-world truth. That's why it's decision support and disagreements are flagged. Real labelled data would be the next step.

**Q13. How did you prevent data leakage?** Split before fitting; one-hot encoding inside the Pipeline so it's fitted on training data only; duplicates dropped first.

**Q14. What do accuracy/precision/recall/F1/confusion matrix mean here?** Accuracy: share correct (0.850). Precision: of predicted X, how many are X. Recall: of true X, how many found. F1: their harmonic mean. Confusion matrix: counts of true vs predicted classes — our errors are between neighbouring severities.

**Q15. Why is the majority baseline relevant?** Always predicting "low" scores 0.494; 0.850 is meaningfully better.

**Q16. How are passwords stored?** Salted hashes (Werkzeug `generate_password_hash`), never plaintext.

**Q17. How is CSRF handled?** Flask-WTF `CSRFProtect`; forms include a token; API calls send `X-CSRFToken`.

**Q18. How do scans not block the web server?** Background thread pool; the request returns 202 and the UI polls the status API.

**Q19. How does cancellation work?** `cancel_requested` DB flag polled by the scan's control object before each request (and an in-process event); no further requests after it's set.

**Q20. Why one Gunicorn worker?** Jobs and the rate limiter are in-process. To scale out use a queue (RQ/Celery) + Redis.

**Q21. How do you protect secrets in reports?** Redaction of tokens/JWTs/e-mails/passwords; cookie *values* and file contents are never stored; only attributes/patterns.

**Q22. What can't it find?** Business-logic flaws, authenticated areas, DOM XSS, JS-rendered content, blind/time-based SQLi, etc.

**Q23. Public sites — can I scan any website?** No: only authorized ones. Verification (file/meta) proves control; attestation is a documented, audited, optional path.

**Q24. What's in the database?** Users, AuthorizedTarget, ScanJob, ScanConfiguration, DiscoveredAsset, VulnerabilityFinding, MLClassification, AgentExecutionLog, GeneratedReport (see ER diagram).

**Q25. What did you test and what didn't you?** Core engine, workflow and reports were run and tested against a controlled fake site (67 tests). Web-layer tests and real LangGraph were written but must be run on a machine with the packages; the app has not been scanned against real Juice Shop/DVWA or deployed until I do it — say this plainly if asked.

**Faculty might also ask:** Why Flask over Django? (lightweight, explicit). Why SQLite→PostgreSQL? (zero-setup dev, production concurrency). What is OWASP A03/A05? (Injection / Security Misconfiguration). What is CWE-89/79? (SQL injection / XSS). What is robots.txt? (crawler etiquette file). Difference between confirmed and potential? (see Q7). How would you add a new check? (subclass `BaseCheck`, register in `registry.py`).
