'use strict';

const code = document.getElementById('code');
const status = document.getElementById('status');
const clipboardButton = document.getElementById('read-clipboard');
const submitButton = document.getElementById('submit-authorization');

function showStatus(message, kind) {
  status.textContent = message;
  status.dataset.kind = kind;
  status.hidden = false;
}

clipboardButton.addEventListener('click', async () => {
  if (!navigator.clipboard || typeof navigator.clipboard.readText !== 'function') {
    showStatus('当前环境不支持读取剪贴板，请使用 HTTPS 访问，或手动粘贴验证码。', 'error');
    return;
  }
  clipboardButton.disabled = true;
  try {
    const text = (await navigator.clipboard.readText()).trim();
    if (!/^[0-9]{6}$/.test(text)) {
      showStatus('剪贴板内容须为 6 位数字，请复制正确的动态验证码。', 'error');
      return;
    }
    code.value = text;
    code.dispatchEvent(new Event('input'));
    code.focus();
    showStatus('已填入验证码，请点击“授权当前 IP”提交。', 'success');
  } catch {
    showStatus('无法读取剪贴板，请允许剪贴板访问，或手动粘贴验证码。', 'error');
  } finally {
    clipboardButton.disabled = false;
  }
});

function startLocalOTP() {
  const storageKey = 'frp-otp.settings';
  const panel = document.getElementById('local-otp');
  const details = document.getElementById('otp-settings');
  const secret = document.getElementById('otp-key');
  const algorithm = document.getElementById('otp-algorithm');
  const scan = document.getElementById('scan-otp');
  const save = document.getElementById('save-otp');
  const clear = document.getElementById('clear-otp');
  const generated = document.getElementById('generated-otp');
  const display = document.getElementById('current-otp');
  const countdown = document.getElementById('otp-countdown');
  const copy = document.getElementById('copy-otp');
  const notice = document.getElementById('otp-status');

  let config;
  let autoValue;
  let displayedStep;

  function report(message, kind = 'error') {
    notice.textContent = message;
    notice.dataset.kind = kind;
    notice.hidden = !message;
  }

  function setConfig(next, saved = false) {
    config = next;
    if (autoValue !== undefined && code.value === autoValue) code.value = '';
    autoValue = undefined;
    displayedStep = undefined;
    generated.hidden = true;
    copy.disabled = true;
    if (next) {
      algorithm.value = next.algorithm;
      clear.disabled = false;
      details.open = false;
      if (serverAlgorithm && next.algorithm !== serverAlgorithm) {
        report(`FRP 授权使用 ${serverAlgorithm}。请选用相同算法以自动填入验证码。`, 'info');
      } else {
        report(saved ? '已保存到本机。' : '', 'success');
      }
    }
  }

  function currentStep() {
    return Math.floor(Date.now() / totp.periodMs);
  }

  function codeForStep(settings, step) {
    if (settings.step !== step) {
      settings.step = step;
      settings.result = totp.generate(settings.key, step);
    }
    return settings.result;
  }

  async function refresh() {
    const settings = config;
    if (!settings) return;
    const step = currentStep();
    countdown.textContent = `${Math.ceil((totp.periodMs - Date.now() % totp.periodMs) / 1000)} 秒后刷新`;
    if (displayedStep === step) return;
    copy.disabled = true;
    try {
      const value = await codeForStep(settings, step);
      if (settings !== config || step !== currentStep()) return;
      displayedStep = step;
      display.textContent = value;
      generated.hidden = false;
      copy.disabled = false;
      if ((!serverAlgorithm || settings.algorithm === serverAlgorithm) && (!code.value || code.value === autoValue)) {
        code.value = value;
        autoValue = value;
      }
    } catch {
      if (settings === config) report('无法生成验证码，请检查浏览器设置。');
    }
  }

  async function loadSettings() {
    let stored;
    try {
      stored = localStorage.getItem(storageKey);
      if (!stored) return;
      const settings = JSON.parse(stored);
      if (settings.version !== 1 || typeof settings.secret !== 'string') throw new Error('Invalid settings');
      const key = await totp.importKey(settings.secret, settings.algorithm);
      setConfig({ key, algorithm: settings.algorithm });
      await refresh();
    } catch {
      details.open = true;
      report('无法读取本机 OTP 设置，请重新输入密钥保存，或清除本机设置。');
    } finally {
      clear.disabled = !stored;
      save.disabled = false;
      scan.disabled = false;
    }
  }

  if (!globalThis.crypto?.subtle) return;
  const serverAlgorithm = panel.dataset.serverAlgorithm;
  const defaultAlgorithm = serverAlgorithm || algorithm.value;
  algorithm.value = defaultAlgorithm;
  panel.hidden = false;
  save.disabled = true;
  void loadSettings();
  setInterval(refresh, 250);
  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'visible') void refresh();
  });
  window.addEventListener('pageshow', refresh);

  if (typeof startQRImport === 'function') {
    startQRImport((text) => {
      const scanned = totp.parseURI(text);
      secret.value = scanned.secret;
      algorithm.value = scanned.algorithm;
      report('已识别密钥和算法，请点击“保存到本机”。', 'success');
    });
  }

  save.addEventListener('click', async () => {
    const value = totp.normalizeSecret(secret.value);
    const selected = algorithm.value;
    const wasClearDisabled = clear.disabled;
    save.disabled = true;
    clear.disabled = true;
    scan.disabled = true;
    try {
      let key;
      try {
        key = await totp.importKey(value, selected);
      } catch {
        report('请输入有效的 Base32 密钥并选择支持的算法。');
        return;
      }
      localStorage.setItem(storageKey, JSON.stringify({ version: 1, secret: value, algorithm: selected }));
      secret.value = '';
      setConfig({ key, algorithm: selected }, true);
      await refresh();
    } catch {
      report('浏览器无法保存本机设置。');
    } finally {
      save.disabled = false;
      scan.disabled = false;
      clear.disabled = config ? false : wasClearDisabled;
    }
  });

  clear.addEventListener('click', () => {
    try {
      localStorage.removeItem(storageKey);
      setConfig(undefined);
      secret.value = '';
      algorithm.value = defaultAlgorithm;
      clear.disabled = true;
      report('已清除本机设置。', 'success');
    } catch {
      report('浏览器无法清除本机设置。');
    }
  });

  code.addEventListener('input', () => { autoValue = undefined; });

  copy.addEventListener('click', async () => {
    if (!config || displayedStep !== currentStep()) {
      void refresh();
      report('验证码正在刷新，请重试。');
      return;
    }
    try {
      await navigator.clipboard.writeText(display.textContent);
      report('已复制验证码。', 'success');
    } catch {
      report('无法写入剪贴板，请手动复制验证码。');
    }
  });

  return async function prepareAuthorizationCode() {
    if (!config || autoValue === undefined || code.value !== autoValue || displayedStep === currentStep()) return true;
    const settings = config;
    await refresh();
    if (config === settings && displayedStep === currentStep()) return true;
    showStatus('验证码正在刷新，请重试。', 'error');
    return false;
  };
}

async function authorize() {
  if (submitButton.disabled) return;
  if (!code.reportValidity()) return;
  submitButton.disabled = true;
  try {
    if (prepareAuthorizationCode && !await prepareAuthorizationCode()) return;
    if (!code.reportValidity()) return;
    const response = await fetch('/knock', {
      method: 'POST',
      headers: { Accept: 'application/json' },
      body: new URLSearchParams({ code: code.value }),
      mode: 'same-origin',
      redirect: 'error',
    });
    const result = await response.json();
    if (typeof result?.message !== 'string' || !result.message) throw new Error('Invalid authorization response');
    showStatus(result.message, response.ok ? 'success' : 'error');
  } catch {
    showStatus('无法确认授权结果，请检查网络后手动重试。', 'error');
  } finally {
    submitButton.disabled = false;
  }
}

function startPWA() {
  const install = document.getElementById('install-app');
  let installPrompt;
  window.addEventListener('beforeinstallprompt', (event) => {
    event.preventDefault();
    installPrompt = event;
    install.hidden = false;
  });
  install.addEventListener('click', async () => {
    if (!installPrompt) return;
    const prompt = installPrompt;
    installPrompt = undefined;
    install.hidden = true;
    try {
      await prompt.prompt();
    } catch {
      // The browser's install menu remains available.
    }
  });
  window.addEventListener('appinstalled', () => { install.hidden = true; });
  if ('serviceWorker' in navigator) {
    navigator.serviceWorker.register('/sw.js').catch(() => {
      // Authorization and local TOTP still work if offline setup fails.
    });
  }
}

const prepareAuthorizationCode = startLocalOTP();
submitButton.addEventListener('click', authorize);
code.addEventListener('keydown', (event) => {
  if (event.key === 'Enter' && !event.isComposing) {
    event.preventDefault();
    if (!event.repeat) void authorize();
  }
});
startPWA();
