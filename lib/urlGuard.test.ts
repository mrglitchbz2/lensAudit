import test from 'node:test';
import assert from 'node:assert/strict';
import { isPrivateOrReservedIp, isSafeHttpHref, validatePublicUrl } from './urlGuard';

test('isPrivateOrReservedIp blocks loopback, private, link-local, metadata, and IPv6 internal ranges', () => {
  const blocked = [
    '127.0.0.1',
    '127.0.1.5',
    '10.0.0.1',
    '172.16.0.1',
    '172.31.255.254',
    '192.168.1.10',
    '169.254.169.254',
    '100.64.0.1',
    '0.0.0.0',
    '::1',
    'fc00::1',
    'fd12:3456::1',
    'fe80::1',
    '::ffff:127.0.0.1',
    '::ffff:169.254.169.254',
  ];
  for (const ip of blocked) {
    assert.equal(isPrivateOrReservedIp(ip), true, `Expected ${ip} to be blocked`);
  }
});

test('isPrivateOrReservedIp allows public IPv4 and IPv6 addresses', () => {
  assert.equal(isPrivateOrReservedIp('93.184.216.34'), false);
  assert.equal(isPrivateOrReservedIp('1.1.1.1'), false);
  assert.equal(isPrivateOrReservedIp('2606:2800:220:1:248:1893:25c8:1946'), false);
});

test('validatePublicUrl blocks dangerous schemes, credentials, ports, and internal hosts', () => {
  const invalidUrls = [
    '',
    'javascript:alert(1)',
    'file:///etc/passwd',
    'data:text/html,<script>alert(1)</script>',
    'http://localhost:3000',
    'http://127.0.0.1/admin',
    'http://169.254.169.254/latest/meta-data/',
    'https://user:pass@example.com',
    'https://example.com:8080/api',
    'http://2130706433/',
    'http://0x7f000001/',
    'http://metadata.google.internal',
    'http://internal',
  ];
  for (const u of invalidUrls) {
    assert.equal(validatePublicUrl(u).allowed, false, `Expected ${u} to be rejected`);
  }
});

test('validatePublicUrl accepts valid public http and https domains', () => {
  const res1 = validatePublicUrl('https://example.com/app');
  assert.equal(res1.allowed, true);
  assert.equal(res1.normalizedUrl, 'https://example.com/app');
  assert.equal(res1.hostname, 'example.com');

  const res2 = validatePublicUrl('example.org');
  assert.equal(res2.allowed, true);
  assert.equal(res2.normalizedUrl, 'https://example.org/');
});

test('isSafeHttpHref only allows http and https protocols', () => {
  assert.equal(isSafeHttpHref('https://example.com'), true);
  assert.equal(isSafeHttpHref('http://example.com'), true);
  assert.equal(isSafeHttpHref('javascript:alert(1)'), false);
  assert.equal(isSafeHttpHref('data:text/html,hi'), false);
});
