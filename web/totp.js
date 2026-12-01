'use strict';

const totp = (() => {
  const periodMs = 30_000;
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const algorithms = ['SHA-1', 'SHA-256', 'SHA-512'];

  function normalizeSecret(secret) {
    return secret.replace(/\s/g, '').toUpperCase().replace(/=+$/, '');
  }

  function decodeBase32(secret) {
    const encoded = normalizeSecret(secret);
    if (!/^[A-Z2-7]+$/.test(encoded) || [1, 3, 6].includes(encoded.length % 8)) {
      throw new Error('Invalid Base32 key');
    }
    const bytes = new Uint8Array(Math.floor(encoded.length * 5 / 8));
    let buffer = 0;
    let bits = 0;
    let index = 0;
    for (const digit of encoded) {
      buffer = (buffer << 5) | alphabet.indexOf(digit);
      bits += 5;
      if (bits >= 8) {
        bits -= 8;
        bytes[index++] = buffer >> bits;
        buffer &= (1 << bits) - 1;
      }
    }
    if (buffer !== 0) throw new Error('Invalid Base32 trailing bits');
    return bytes;
  }

  async function importKey(secret, algorithm) {
    if (!algorithms.includes(algorithm)) throw new Error('Invalid TOTP algorithm');
    return crypto.subtle.importKey('raw', decodeBase32(secret), { name: 'HMAC', hash: algorithm }, false, ['sign']);
  }

  function parseURI(text) {
    let uri;
    try {
      uri = new URL(text);
    } catch {
      throw new Error('请扫描 TOTP 设置二维码（otpauth://totp/）。');
    }
    if (uri.protocol !== 'otpauth:' || uri.host.toLowerCase() !== 'totp' || uri.username || uri.password) {
      throw new Error('请扫描 TOTP 设置二维码（otpauth://totp/）。');
    }

    const params = uri.searchParams;
    if (['secret', 'algorithm', 'digits', 'period'].some(name => params.getAll(name).length > 1)) {
      throw new Error('二维码包含重复的 OTP 设置。');
    }
    if ((params.get('digits') ?? '6') !== '6' || (params.get('period') ?? '30') !== '30') {
      throw new Error('仅支持 6 位验证码和 30 秒周期。');
    }
    const hash = (params.get('algorithm') ?? 'SHA1').toUpperCase();
    const algorithm = algorithms.find(name => name === hash || name.replace('-', '') === hash);
    if (!algorithm) throw new Error('二维码使用了不支持的 OTP 算法。');

    const secret = normalizeSecret(params.get('secret') ?? '');
    try {
      decodeBase32(secret);
    } catch {
      throw new Error('二维码缺少有效的 Base32 密钥。');
    }
    return { secret, algorithm };
  }

  async function generate(key, step, digits = 6) {
    const counter = new DataView(new ArrayBuffer(8));
    counter.setBigUint64(0, BigInt(step));
    const signature = new DataView(await crypto.subtle.sign('HMAC', key, counter));
    const offset = signature.getUint8(signature.byteLength - 1) & 0x0f;
    const value = signature.getUint32(offset) & 0x7fffffff;
    return String(value % 10 ** digits).padStart(digits, '0');
  }

  return { periodMs, normalizeSecret, importKey, parseURI, generate };
})();
