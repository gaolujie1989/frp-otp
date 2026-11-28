const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const { test } = require('node:test');

// Exercise the shipped script with stubbed clipboard and DOM boundaries.
const script = fs.readFileSync('web/page.js', 'utf8');
const totpScript = fs.readFileSync('web/totp.js', 'utf8');
const { webcrypto } = require('node:crypto');

function page(readText) {
  const elements = {
    code: { value: '999999', focus() { this.focused = true; }, dispatchEvent() {} },
    status: { textContent: '', hidden: true, dataset: {} },
    'read-clipboard': { disabled: false, addEventListener(type, listener) { this[type] = listener; } },
  };
  const navigator = readText ? { clipboard: { readText } } : {};
  const emptyElement = { addEventListener() {} };
  vm.runInNewContext(script, {
    document: { getElementById: id => elements[id] ?? emptyElement },
    window: { addEventListener() {} },
    Event,
    navigator,
  });
  return elements;
}

test('reads exactly six digits and preserves leading zeros without submitting', async () => {
  const elements = page(async () => ' \n012345\t');
  assert.equal(typeof elements['read-clipboard'].click, 'function', 'clipboard button has no click handler');
  await elements['read-clipboard'].click();
  assert.equal(elements.code.value, '012345');
  assert.equal(elements.code.focused, true);
  assert.equal(elements.status.hidden, false);
  assert.equal(elements.status.dataset.kind, 'success');
});

test('invalid clipboard content leaves the existing code intact and shows an error', async () => {
  for (const value of ['', '12345', '1234567', 'abc123456', '123\n456', '１２３４５６', '123 456']) {
    const elements = page(async () => value);
    assert.equal(typeof elements['read-clipboard'].click, 'function', 'clipboard button has no click handler');
    await elements['read-clipboard'].click();
    assert.equal(elements.code.value, '999999', JSON.stringify(value));
    assert.equal(elements.status.hidden, false);
    assert.equal(elements.status.dataset.kind, 'error');
    assert.match(elements.status.textContent, /6/);
  }
});

test('unsupported clipboard and denied permissions provide manual input guidance', async () => {
  for (const readText of [undefined, async () => { throw new Error('permission denied'); }]) {
    const elements = page(readText);
    assert.equal(typeof elements['read-clipboard'].click, 'function', 'clipboard button has no click handler');
    await elements['read-clipboard'].click();
    assert.equal(elements.code.value, '999999');
    assert.equal(elements.status.hidden, false);
    assert.match(elements.status.textContent, /手动/);
    assert.equal(elements['read-clipboard'].disabled, false);
  }
});

test('clipboard button is disabled while a read is pending and restored afterward', async () => {
  let resolve;
  const elements = page(() => new Promise(done => { resolve = done; }));
  assert.equal(typeof elements['read-clipboard'].click, 'function', 'clipboard button has no click handler');
  const pending = elements['read-clipboard'].click();
  assert.equal(elements['read-clipboard'].disabled, true);
  resolve('123456');
  await pending;
  assert.equal(elements['read-clipboard'].disabled, false);
});

test('TOTP matches RFC 6238 Appendix B for SHA-1, SHA-256 and SHA-512', async () => {
  const totp = vm.runInNewContext(totpScript + '\ntotp;', { crypto: webcrypto });
  const vectors = [
    ['SHA-1', 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ', ['94287082', '07081804', '65353130']],
    ['SHA-256', 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA', ['46119246', '68084774', '77737706']],
    ['SHA-512', 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA', ['90693936', '25091201', '47863826']],
  ];
  for (const [algorithm, secret, expected] of vectors) {
    const key = await totp.importKey(secret, algorithm);
    for (const [index, time] of [59, 1111111109, 20000000000].entries()) {
      const step = Math.floor(time / 30);
      assert.equal(await totp.generate(key, step, 8), expected[index]);
      assert.equal(await totp.generate(key, step), expected[index].slice(-6));
    }
  }
  const key = await totp.importKey('gez dgnbvgy3tqojq gezdgnbvgy3tqojq', 'SHA-1');
  assert.equal(await totp.generate(key, 1), '287082');
  await assert.rejects(totp.importKey('MZ', 'SHA-512'), /trailing bits/);
  await assert.rejects(totp.importKey('invalid-32', 'SHA-512'), /Base32/);
  await assert.rejects(totp.importKey('MY======', 'MD5'), /algorithm/);
});
