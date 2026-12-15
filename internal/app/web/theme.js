'use strict';
// Day or night. Loaded in <head> of every page so the right colours come
// before the first paint. No choice stored = follow the system. A change in
// one tab reaches the others (and the embedded monitor) at once.
(function () {
  const KEY = 'nimbai-theme';
  const apply = (t) => {
    if (t === 'light' || t === 'dark') document.documentElement.dataset.theme = t;
    else delete document.documentElement.dataset.theme;
  };
  let t = null;
  try { t = localStorage.getItem(KEY); } catch (e) { /* storage off */ }
  apply(t);
  window.addEventListener('storage', (e) => { if (e.key === KEY) apply(e.newValue); });
  window.nimbaiTheme = {
    get: () => { try { return localStorage.getItem(KEY) || 'auto'; } catch (e) { return 'auto'; } },
    set: (v) => {
      try { if (v === 'auto') localStorage.removeItem(KEY); else localStorage.setItem(KEY, v); } catch (e) { /* storage off */ }
      apply(v);
    },
    // what is shown right now, for pages that pass it on (the map)
    effective: () => document.documentElement.dataset.theme ||
      (window.matchMedia && matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light'),
  };
})();
