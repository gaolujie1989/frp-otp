'use strict';

(() => {
  const storageKey = 'frp-otp.theme';
  const systemTheme = window.matchMedia('(prefers-color-scheme: dark)');
  const colorScheme = document.querySelector('meta[name="color-scheme"]');
  const themeColor = document.querySelector('meta[name="theme-color"]');
  let preference = 'system';

  try {
    const saved = localStorage.getItem(storageKey);
    if (saved === 'light' || saved === 'dark') preference = saved;
  } catch {
    // Keep the system preference when storage is unavailable.
  }

  function applyTheme() {
    const dark = preference === 'system' ? systemTheme.matches : preference === 'dark';
    const theme = dark ? 'dark' : 'light';
    document.documentElement.dataset.theme = theme;
    colorScheme.content = theme;
    themeColor.content = dark ? '#101722' : '#1d4ed8';
  }

  applyTheme();
  systemTheme.addEventListener('change', () => {
    if (preference === 'system') applyTheme();
  });
  document.addEventListener('DOMContentLoaded', () => {
    const select = document.getElementById('theme-select');
    select.value = preference;
    select.hidden = false;
    select.addEventListener('change', () => {
      preference = select.value;
      applyTheme();
      try {
        localStorage.setItem(storageKey, preference);
      } catch {
        // The selection still applies for this page.
      }
    });
  });
})();
