// Confirmation prompts without inline handlers (CSP-safe): <form data-confirm="Are you sure?">
document.querySelectorAll("form[data-confirm]").forEach((f) =>
  f.addEventListener("submit", (e) => { if (!window.confirm(f.dataset.confirm)) e.preventDefault(); }));
