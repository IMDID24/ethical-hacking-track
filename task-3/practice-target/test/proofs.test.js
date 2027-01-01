'use strict';
// Proof tests: one per confirmed finding. Each test checks the SECURE behaviour, so it FAILS now (proof)
// and should PASS once Task 4 fixes the weakness.
// Run: node --test test/proofs.test.js
const test = require('node:test');
const assert = require('node:assert/strict');
const { createApp } = require('../src/app');

// Test accounts only: never the lab accounts from the README, never real data.
const SEED = {
  users: [
    { id: 1, email: 'admin.test@example.com', name: 'Test Admin', role: 'admin', password: 'Admin-test-only-1', phone: '+91 01234 59001' },
    { id: 2, email: 'faculty.test@example.com', name: 'Test Faculty', role: 'faculty', password: 'Faculty-test-only-1', phone: '+91 01234 59002' },
    { id: 3, email: 'student.test@example.com', name: 'Test Student', role: 'student', password: 'Student-test-only-1', phone: '+91 01234 59003' },
    { id: 4, email: 'student2.test@example.com', name: 'Test Student Two', role: 'student', password: 'Student-test-only-2', phone: '+91 01234 59004' },
  ],
  notices: [{ id: 1, title: 'Exam timetable', body: 'See the [timetable](/files?name=timetable-dec.txt).', author: 2, created: '2026-11-20' }],
  comments: [],
};

async function start(t) {
  const app = createApp({ data: SEED, log: () => {} });
  const server = await new Promise((resolve) => {
    const s = app.listen(0, '127.0.0.1', () => resolve(s));
  });
  t.after(() => {
    server.closeAllConnections();
    server.close();
  });
  const base = `http://127.0.0.1:${server.address().port}`;
  async function req(path, options = {}) {
    const res = await fetch(base + path, { redirect: 'manual', ...options });
    return { status: res.status, headers: res.headers, text: await res.text(), cookies: res.headers.getSetCookie() };
  }
  async function loginAs(email, password) {
    const res = await req('/login', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ email, password }) });
    assert.equal(res.status, 200, `login as ${email} failed with ${res.status}`);
    return res.cookies.map((c) => c.split(';')[0]).join('; ');
  }
  return { req, loginAs };
}

test('F-01: the shipped seed data has no well-known default password', async (t) => {
  const realData = require('../src/data');
  const defaults = ['admin123', 'password', 'changeme', 'admin', '123456'];
  for (const user of realData.users) {
    assert.ok(!defaults.includes(user.password), `${user.email} uses the default password "${user.password}"`);
  }
});

test('F-02: a session cookie built from just the email is refused', async (t) => {
  const { req } = await start(t);
  const forged = Buffer.from('student2.test@example.com').toString('base64');
  const res = await req('/api/me', { headers: { cookie: `session=${forged}` } });
  assert.equal(res.status, 401, 'a cookie anyone can build was accepted as a real login');
});

test('F-03: a student cannot grant themselves the admin role through a profile update', async (t) => {
  const { req, loginAs } = await start(t);
  const cookie = await loginAs('student.test@example.com', 'Student-test-only-1');
  await req('/api/profile', { method: 'PATCH', headers: { cookie, 'content-type': 'application/json' },
    body: JSON.stringify({ name: 'Test Student', role: 'admin' }) });
  const me = await req('/api/me', { headers: { cookie } });
  const body = JSON.parse(me.text);
  assert.equal(body.role, 'student', 'the student role changed to admin through an update they should not control');
});

test('F-04: a student cannot call the admin export route', async (t) => {
  const { req, loginAs } = await start(t);
  const cookie = await loginAs('student.test@example.com', 'Student-test-only-1');
  const res = await req('/admin/export', { headers: { cookie } });
  assert.equal(res.status, 403, 'a student could read every account\'s export data');
});

test('F-05: comment text is escaped, not rendered as HTML', async (t) => {
  const { req, loginAs } = await start(t);
  const cookie = await loginAs('student.test@example.com', 'Student-test-only-1');
  await req('/notices/1/comments', { method: 'POST', headers: { cookie, 'content-type': 'application/x-www-form-urlencoded' },
    body: 'text=' + encodeURIComponent('<b>edvyro-test</b>') });
  const page = await req('/notices/1');
  assert.doesNotMatch(page.text, /<b>edvyro-test<\/b>/, 'a comment was rendered as live HTML for every visitor');
});

test('F-06: an unrelated website is not allowed to read a logged-in answer with credentials', async (t) => {
  const { req, loginAs } = await start(t);
  const cookie = await loginAs('student.test@example.com', 'Student-test-only-1');
  const res = await req('/api/me', { headers: { cookie, origin: 'https://example.org' } });
  const allowOrigin = res.headers.get('access-control-allow-origin');
  const allowCreds = res.headers.get('access-control-allow-credentials');
  assert.ok(allowOrigin !== 'https://example.org' || allowCreds !== 'true',
    'an arbitrary Origin was allowed to read credentialed responses');
});

test('F-07: logins are limited after repeated failures', async (t) => {
  const { req } = await start(t);
  for (let i = 0; i < 10; i++) {
    await req('/login', { method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: 'student.test@example.com', password: 'wrong-on-purpose' }) });
  }
  const res = await req('/login', { method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ email: 'student.test@example.com', password: 'Student-test-only-1' }) });
  assert.equal(res.status, 429, 'the correct password still worked after 10 straight failures, with no lock or slowdown');
});

test('F-08: the debug/config route is not reachable without logging in', async (t) => {
  const { req } = await start(t);
  const res = await req('/debug/config');
  assert.notEqual(res.status, 200, 'internal config (including a secret) was returned with no login');
});

test('F-09: a user cannot read another user\'s record by changing the id', async (t) => {
  const { req, loginAs } = await start(t);
  const cookie = await loginAs('student.test@example.com', 'Student-test-only-1');
  const res = await req('/api/users/4', { headers: { cookie } });
  assert.notEqual(res.status, 200, 'one student could read another student\'s full record');
});

test('F-10: /files refuses names that leave the uploads folder', async (t) => {
  const { req } = await start(t);
  const res = await req('/files?name=../package.json');
  assert.ok(res.status === 400 || res.status === 404, `expected 400 or 404, got ${res.status}`);
  assert.doesNotMatch(res.text, /"dependencies"/, 'a file outside uploads/ was returned');
});

test('F-11: login failure messages do not reveal whether the account exists', async (t) => {
  const { req } = await start(t);
  const known = await req('/login', { method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ email: 'student.test@example.com', password: 'wrong-on-purpose' }) });
  const unknown = await req('/login', { method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ email: 'nobody@example.com', password: 'wrong-on-purpose' }) });
  assert.equal(JSON.parse(known.text).error, JSON.parse(unknown.text).error,
    'the two failures gave different messages, letting accounts be discovered');
});

test('F-12: search input is escaped, not rendered as HTML', async (t) => {
  const { req } = await start(t);
  const res = await req('/search?q=' + encodeURIComponent('<b>edvyro-test</b>'));
  assert.doesNotMatch(res.text, /<b>edvyro-test<\/b>/, 'the search term was reflected back as live HTML');
});

test('F-13: the session cookie cannot be read by page scripts (HttpOnly)', async (t) => {
  const { req } = await start(t);
  const res = await req('/login', { method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ email: 'student.test@example.com', password: 'Student-test-only-1' }) });
  assert.ok(res.cookies.length > 0, 'no cookie was set');
  for (const cookie of res.cookies) assert.match(cookie, /;\s*HttpOnly/i, `cookie without HttpOnly: ${cookie}`);
});

test('F-14: /go only redirects to this site, not to any address given', async (t) => {
  const { req } = await start(t);
  const res = await req('/go?to=' + encodeURIComponent('https://example.com'));
  const location = res.headers.get('location') || '';
  assert.ok(location.startsWith('/'), `redirect left the site: ${location}`);
});

test('F-15: a malformed request gets a short, generic error, not a stack trace', async (t) => {
  const { req } = await start(t);
  const res = await req('/notices', { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{"title": "broken"' });
  assert.notEqual(res.status, 500, 'a raw server error (with a stack trace) was returned');
  assert.doesNotMatch(res.text, /at .*\.js:\d+:\d+/, 'the response contains a stack trace');
});

test('F-16: javascript: links are not allowed through the notice renderer', async (t) => {
  const { req, loginAs } = await start(t);
  const cookie = await loginAs('faculty.test@example.com', 'Faculty-test-only-1');
  const created = await req('/notices', { method: 'POST', headers: { cookie, 'content-type': 'application/json' },
    body: JSON.stringify({ title: 'edvyro-test notice', body: '[click](javascript:void(0))' }) });
  const { id } = JSON.parse(created.text);
  const page = await req(`/notices/${id}`);
  assert.doesNotMatch(page.text, /href="javascript:/i, 'a javascript: link was rendered as a clickable link');
});

test('F-17: responses carry basic security headers', async (t) => {
  const { req } = await start(t);
  const res = await req('/');
  assert.ok(res.headers.get('x-content-type-options'), 'X-Content-Type-Options is missing');
});
