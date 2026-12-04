# Explained simply

## The crawler (like a polite robot clicking links)
1. Starts at your URL. Keeps a to-do list (queue) and a "seen" list so it never visits the same page twice.
2. Downloads a page, finds links (`<a href>`) and forms (`<form>` + `<input name>`), and records query parameters like `?id=5`.
3. Only follows links on **your** site (scope). External links are counted, never visited.
4. Stops at the depth/page limits, waits between requests (rate limit), and obeys `robots.txt`.
5. If a page is mostly empty HTML plus JavaScript (a React/Vue app), it says so in "Crawl limitations" instead of pretending it saw everything.

## The scanner (safe probes, evidence first)
* **SQL injection:** send the normal value, then the value + `'` (breaks a SQL string) and + `''` (a balanced pair). If a *database-specific* error message appears only with the single quote, that is strong evidence → **confirmed**. Error but no comparison → **potential**. A generic "500 error" proves nothing, so it is not called confirmed. We never read or change data.
* **XSS:** send a harmless random word (`wsx1a2b…`) and check whether it comes back. Then send inert markup like `<wsx1a2bx>` and parse the reply the way a browser would. If a real element appears, the site is not encoding output → confirmed *injection point*. If `<` came back as `&lt;`, it is safe → informational. We never run JavaScript.
* **Misconfigurations:** read headers (CSP, HSTS, X-Frame-Options…), cookie flags (Secure/HttpOnly/SameSite), directory listings, stack traces, exposed `.env`/`.git` files (pattern-checked; contents never stored).

## The agentic workflow (9 nodes sharing one "state" dictionary)
Target validation → Authorization & scope → Attack-surface analysis (crawl) → **Check selection** → Safe scan execution → Finding normalization → ML classification → Prioritization → Report.
* "Agentic" = it *looks at what was discovered and decides*: no parameters found → SQLi/XSS are skipped with a written reason; quick profile → no active tests.
* Failures are handled per node; cancel stops requests; every decision is logged (see the Agent log tab).
* It **cannot** weaken security: the node functions only receive the `SafeHTTPClient`, which enforces scope, SSRF rules, rate limits and budget. There is no "raw request" tool.
* LangGraph runs the graph. No API key needed: the decision policy is deterministic. If you set `ANTHROPIC_API_KEY`, an LLM only *rewrites the summary text*. Be ready to say this honestly in the viva: the planning is rule-based inside a graph; the value is the structured, auditable, state-driven pipeline.

## The ML model
* **Task:** given a finding's features (category, confidence, evidence strength, exposure, asset type, validation status, impact) predict Low/Medium/High/Critical.
* **Data:** *synthetic* — we generate rows and label them with a documented scoring formula plus 0.25 random noise so labels aren't perfectly deterministic. Real labelled data of this shape is not publicly available.
* **Model:** Random Forest (many decision trees voting) inside a scikit-learn Pipeline with one-hot encoding. Train/test split (75/25, stratified) happens **before** fitting, and preprocessing is inside the pipeline → no data leakage.
* **Result (real, from `trained_models/metrics.json`):** accuracy 0.850 vs a 0.494 "always guess the most common class" baseline; macro F1 0.831.
* **Honest meaning:** it learned *our rule*, so the score shows it learned the rule, not that it predicts real-world severity. Therefore it is decision support: rule severity stays authoritative, disagreements are flagged "ML higher/lower" for human review.
* If the model file is missing the UI says "not trained" and the scan still works.
