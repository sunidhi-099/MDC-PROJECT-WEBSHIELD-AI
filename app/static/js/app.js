// Shared front-end helpers. No inline scripts anywhere (strict Content-Security-Policy).
(function () {
  "use strict";
  const csrf = () => document.querySelector('meta[name="csrf-token"]').content;
  window.wsFetch = (url, opts = {}) =>
    fetch(url, Object.assign({ credentials: "same-origin", headers: { "X-CSRFToken": csrf(), "Accept": "application/json", "Content-Type": "application/json" } }, opts))
      .then(async (r) => ({ ok: r.ok, status: r.status, body: await r.json().catch(() => ({})) }));

  const COLORS = { critical: "#b91c1c", high: "#ea580c", medium: "#ca8a04", low: "#2563eb", info: "#64748b",
                   queued: "#64748b", running: "#0284c7", completed: "#16a34a", failed: "#dc2626", cancelled: "#b45309" };
  // <canvas data-chart="bar|doughnut" data-labels='[...]' data-values='[...]'> -> Chart.js
  document.querySelectorAll("canvas[data-chart]").forEach((cv) => {
    if (!window.Chart) return;
    const labels = JSON.parse(cv.dataset.labels), values = JSON.parse(cv.dataset.values), type = cv.dataset.chart;
    new Chart(cv, {
      type, data: { labels, datasets: [{ data: values, backgroundColor: labels.map((l) => COLORS[l] || "#22d3ee"), borderWidth: 0 }] },
      options: { maintainAspectRatio: false, plugins: { legend: { display: type === "doughnut", labels: { color: "#cbd5e1" } } },
                 scales: type === "bar" ? { x: { ticks: { color: "#cbd5e1" }, grid: { display: false } }, y: { beginAtZero: true, ticks: { color: "#cbd5e1", precision: 0 }, grid: { color: "#1f2d47" } } } : {} },
    });
  });

  // Live scan progress page: poll the REST API every 2 s.
  const prog = document.getElementById("scan-live");
  if (prog) {
    const id = prog.dataset.scanId, bar = document.getElementById("scan-bar"), stage = document.getElementById("scan-stage"),
          badge = document.getElementById("scan-status"), box = document.getElementById("log-box"), actions = document.getElementById("scan-actions");
    let last = 0, done = ["completed", "failed", "cancelled"].includes(prog.dataset.status);
    const esc = (s) => s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
    async function tick() {
      const s = await window.wsFetch(`/api/v1/scans/${id}`);
      if (!s.ok) return;
      const sc = s.body.scan;
      bar.style.width = sc.progress + "%"; bar.textContent = sc.progress + "%";
      stage.textContent = sc.stage || ""; badge.textContent = sc.status; badge.className = "badge st-" + sc.status;
      const l = await window.wsFetch(`/api/v1/scans/${id}/logs?after=${last}`);
      if (l.ok) l.body.logs.forEach((x) => { last = x.id; const d = document.createElement("div"); d.className = "log-" + x.level; d.innerHTML = `[${esc(x.created_at.slice(11, 19))}] <b>${esc(x.node)}</b> ${esc(x.message)}`; box.appendChild(d); box.scrollTop = box.scrollHeight; });
      if (["completed", "failed", "cancelled"].includes(sc.status)) { done = true; if (actions) actions.dataset.finished = "1"; window.location.reload(); }
    }
    if (!done) { tick(); const t = setInterval(() => { if (done) clearInterval(t); else tick(); }, 2000); }
  }
})();
