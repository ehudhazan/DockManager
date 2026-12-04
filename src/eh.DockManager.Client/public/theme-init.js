// File: src/eh.DockManager.Client/public/theme-init.js
// Pre-paint theme and density initialization (external file so script-src 'self' CSP stays strict).
(function () {
  try {
    var t = localStorage.getItem('ehdm.theme') || 'dark';
    var d = localStorage.getItem('ehdm.density') || 'compact';
    var eff = t === 'system'
      ? (window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark')
      : (t === 'light' ? 'light' : 'dark');
    var root = document.documentElement;
    root.classList.remove('dark', 'light');
    root.classList.add(eff);
    root.setAttribute('data-density', d === 'comfortable' ? 'comfortable' : 'compact');
    var meta = document.querySelector('meta[name="theme-color"]');
    if (meta) meta.setAttribute('content', eff === 'light' ? '#f8fafc' : '#06080d');
  } catch (e) {}
})();
