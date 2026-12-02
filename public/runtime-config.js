(function initDocuVaultRuntimeConfig() {
  if (typeof window === 'undefined') return;
  const apiBase = String(window.__DOCUVAULT_API_BASE__ || '').replace(/\/+$/, '');
  window.docuvaultApiUrl = function docuvaultApiUrl(path) {
    if (!path || typeof path !== 'string') return path;
    if (/^https?:\/\//i.test(path)) return path;
    if (!apiBase) return path;
    return `${apiBase}${path.startsWith('/') ? path : `/${path}`}`;
  };

  if (apiBase && typeof window.fetch === 'function') {
    const nativeFetch = window.fetch.bind(window);
    window.fetch = function docuvaultFetch(input, init) {
      if (typeof input === 'string' && input.startsWith('/api/')) {
        const nextInit = { ...(init || {}) };
        if (!nextInit.credentials) {
          nextInit.credentials = 'include';
        }
        return nativeFetch(`${apiBase}${input}`, nextInit);
      }
      return nativeFetch(input, init);
    };
  }
})();
