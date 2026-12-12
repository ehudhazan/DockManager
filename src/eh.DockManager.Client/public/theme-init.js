// File: src/eh.DockManager.Client/public/theme-init.js
// Pre-paint theme initialization (external file so script-src 'self' CSP stays strict).
(function () {
  try {
    var t = localStorage.getItem('ehdm.theme') || 'dark';
    var eff = t === 'system'
      ? (window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark')
      : (t === 'light' ? 'light' : 'dark');
    var root = document.documentElement;
    root.classList.remove('dark', 'light');
    root.classList.add(eff);
    var meta = document.querySelector('meta[name="theme-color"]');
    if (meta) meta.setAttribute('content', eff === 'light' ? '#f8fafc' : '#090b10');
  } catch (e) {}
})();
