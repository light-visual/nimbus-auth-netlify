import { createHandler } from '../lib/handler.mjs';
import { createMemoryStore } from './memory-store.mjs';

const handler = createHandler(createMemoryStore());
const results = [];

function check(name, ok, extra = '') {
  results.push({ name, ok });
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${extra ? '  — ' + extra : ''}`);
}

async function call(path, options = {}) {
  const headers = { 'Content-Type': 'application/json', ...(options.headers || {}) };
  const res = await handler(new Request('http://localhost' + path, { ...options, headers }));
  let body = null;
  try {
    body = await res.json();
  } catch {}
  return { status: res.status, body, headers: res.headers };
}

let r = await call('/api/health');
check(
  'health',
  r.status === 200 && r.body.ok === true && r.body.storage === 'netlify-blobs' && r.headers.get('access-control-allow-origin') === '*',
  `status=${r.status}`
);

r = await call('/api/register', { method: 'OPTIONS' });
check('OPTIONS', r.status === 204 && r.headers.get('access-control-allow-origin') === '*', `status=${r.status}`);

const username = 'NetlifyTest';
r = await call('/api/register', {
  method: 'POST',
  body: JSON.stringify({ username, password: 'secret123', repeat: 'secret123' })
});
check('register', r.status === 201 && Boolean(r.body.token) && r.body.user.username === username, `status=${r.status} ${r.body?.error || ''}`);
const token = r.body?.token;
const uuid = r.body?.user?.uuid;

check('offline uuid', /^[0-9a-f]{8}-[0-9a-f]{4}-3[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(uuid || ''), uuid);

r = await call('/api/me', { headers: { Authorization: `Bearer ${token}` } });
check('me after register', r.status === 200 && r.body.user.username === username, `status=${r.status}`);

r = await call('/api/register', {
  method: 'POST',
  body: JSON.stringify({ username: username.toUpperCase(), password: 'secret123', repeat: 'secret123' })
});
check('duplicate username', r.status === 409, `status=${r.status}`);

r = await call('/api/register', {
  method: 'POST',
  body: JSON.stringify({ username: 'ab', password: 'secret123', repeat: 'secret123' })
});
check('bad username', r.status === 400, `status=${r.status}`);

r = await call('/api/register', {
  method: 'POST',
  body: JSON.stringify({ username: 'OtherUser', password: 'secret123', repeat: 'different' })
});
check('password mismatch', r.status === 400, `status=${r.status}`);

r = await call('/api/login', {
  method: 'POST',
  body: JSON.stringify({ username, password: 'wrongpass' })
});
check('wrong password', r.status === 401, `status=${r.status}`);

r = await call('/api/login', {
  method: 'POST',
  body: JSON.stringify({ username: 'NoSuchUser', password: 'secret123' })
});
check('unknown user', r.status === 401, `status=${r.status}`);

r = await call('/api/login', {
  method: 'POST',
  body: JSON.stringify({ username, password: 'secret123' })
});
check('login', r.status === 200 && Boolean(r.body.token), `status=${r.status} ${r.body?.error || ''}`);
const token2 = r.body?.token;

r = await call('/api/logout', { method: 'POST', headers: { Authorization: `Bearer ${token2}` } });
check('logout', r.status === 200, `status=${r.status}`);

r = await call('/api/me', { headers: { Authorization: `Bearer ${token2}` } });
check('me after logout', r.status === 401, `status=${r.status}`);

r = await call('/api/me', { headers: { Authorization: `Bearer ${token}` } });
check('first session still valid', r.status === 200, `status=${r.status}`);

r = await call('/api/nope');
check('unknown endpoint', r.status === 404, `status=${r.status}`);

r = await call('/api/login', {
  method: 'POST',
  body: JSON.stringify({ username, password: 'x'.repeat(17 * 1024) })
});
check('oversized body', r.status === 400, `status=${r.status}`);

r = await call('/api/login', { method: 'POST', body: '{not json' });
check('bad json', r.status === 400, `status=${r.status}`);

// ---------------------------------------------------------------- social + skins

const skinPng = 'iVBORw0KGgoAAAANSUhEUgAAAEAAAABACAYAAACqaXHeAAAAAXNSR0IArs4c6QAAAARnQU1BAACxjwv8YQUAAAAJcEhZcwAADsMAAA7DAcdvqGQAAAIISURBVHhe7dkxSgNRFIXhrMDCwlgkiIIgpNHaXbgEQQtXIBYW1hb2YmPjBlyEbXbhAgTLJwkI8Zsww3P0ZYa5B340yeFy/6uIJKNRQ2bTcapj/nxbi/N6F4VFYXFe76KwKCzO610UFoXFeb2LwqKwOK93UVgUFuf1LgqLwuK83kVhUVic17kcjLdTHQqLfbEv7lM8LiwuLPbFvrhP8biwLJZ8f71fy6AO8PGZ0mR2uPx+8XXxeFAHWMcgDrAQfXu8rsh/P2dfFBb3KR4XllXpl7uLJavP2ReFxX2Kx4XFn7zYF4XFfTae6elJqsO+2bk5S21wnpk+nKc67GdHYbFvFMrFeUZhsZ8dhcW+USgX5xmFxX52FBb7RqFcnGcUFvuN2T0+Sqso7OuiQJpf1mK/CQVz0bcShdoeYO/p6gc+Z78JhXLRtxKF4gBxgDhAqwOs+6Pn4xwUykXfShRqe4D//g3wX3Gxr28lCg3+AFv7k1rsu3AcIA4QB6gI+zgHhRQW+/pGIpFIJBKJRCKRSCQSifx5fFNV7Bvf0BD7nYvCYt8oLPY7F4XFvlFY7HcuCot9o7DY33h8k1RhXxcFc3Gf4qkIxQHiAHGAOEAc4PcH8KMuse8+xVMRGvoB/DBV7CuksNh3n+JRSGGxr5DCYt99ikchhcW+QgqLffcpHoUUFvsKKSz23Sc3X6hI8qLdVNjjAAAAAElFTkSuQmCC';
const username2 = 'SecondUser';
r = await call('/api/register', {
  method: 'POST',
  body: JSON.stringify({ username: username2, password: 'secret123', repeat: 'secret123' })
});
check('register second user', r.status === 201 && Boolean(r.body.token), `status=${r.status}`);
const tokenFriend = r.body?.token;

r = await call('/api/friends/request', {
  method: 'POST',
  headers: { Authorization: `Bearer ${token}` },
  body: JSON.stringify({ username: username2 })
});
check('friend request', r.status === 200 && r.body.ok && r.body.pending === true, `status=${r.status} ${r.body?.error || ''}`);

r = await call('/api/friends', { headers: { Authorization: `Bearer ${tokenFriend}` } });
check('incoming request visible', r.status === 200 && r.body.incoming.some((u) => u.username === username), `status=${r.status}`);

r = await call('/api/friends/accept', {
  method: 'POST',
  headers: { Authorization: `Bearer ${tokenFriend}` },
  body: JSON.stringify({ username })
});
check('accept request', r.status === 200 && r.body.ok, `status=${r.status} ${r.body?.error || ''}`);

r = await call('/api/friends', { headers: { Authorization: `Bearer ${token}` } });
check('friend list', r.status === 200 && r.body.friends.some((u) => u.username === username2), `status=${r.status}`);

r = await call('/api/presence', { method: 'POST', headers: { Authorization: `Bearer ${token}` } });
check('presence', r.status === 200 && r.body.ok, `status=${r.status}`);

r = await call('/api/friends', { headers: { Authorization: `Bearer ${tokenFriend}` } });
check('online status', r.status === 200 && r.body.friends.find((u) => u.username === username)?.online === true, `status=${r.status}`);

r = await call('/api/chat', {
  method: 'POST',
  headers: { Authorization: `Bearer ${token}` },
  body: JSON.stringify({ to: username2, text: 'Привет, это тест' })
});
check('send message', r.status === 201 && r.body.message?.text === 'Привет, это тест', `status=${r.status} ${r.body?.error || ''}`);

r = await call('/api/friends', { headers: { Authorization: `Bearer ${tokenFriend}` } });
check('unread counter', r.status === 200 && r.body.unread === 1, `unread=${r.body?.unread}`);

r = await call(`/api/chat?with=${username}`, { headers: { Authorization: `Bearer ${tokenFriend}` } });
check('chat history', r.status === 200 && r.body.messages.some((m) => m.text === 'Привет, это тест'), `status=${r.status}`);

r = await call('/api/chat/read', {
  method: 'POST',
  headers: { Authorization: `Bearer ${tokenFriend}` },
  body: JSON.stringify({ with: username })
});
check('mark read', r.status === 200 && r.body.ok, `status=${r.status}`);

r = await call('/api/friends', { headers: { Authorization: `Bearer ${tokenFriend}` } });
check('unread cleared', r.status === 200 && r.body.unread === 0, `unread=${r.body?.unread}`);

r = await call('/api/signal', {
  method: 'POST',
  headers: { Authorization: `Bearer ${token}` },
  body: JSON.stringify({ to: username2, type: 'offer', callId: 'call-1', data: { sdp: 'test-offer' } })
});
check('send call offer', r.status === 201 && r.body.message?.type === 'offer', `status=${r.status} ${r.body?.error || ''}`);

r = await call('/api/signal?after=0', { headers: { Authorization: `Bearer ${tokenFriend}` } });
check('receive call signal', r.status === 200 && r.body.messages.some((m) => m.type === 'offer' && m.data?.sdp === 'test-offer'), `status=${r.status}`);

r = await call('/api/signal?after=0', { headers: { Authorization: `Bearer ${token}` } });
check('signals are private', r.status === 200 && !r.body.messages.some((m) => m.callId === 'call-1'), `status=${r.status}`);

r = await call('/api/skin', {
  method: 'POST',
  headers: { Authorization: `Bearer ${token}` },
  body: JSON.stringify({ data: `data:image/png;base64,${skinPng}`, model: 'wide' })
});
check('upload skin', r.status === 200 && r.body.skin?.model === 'wide', `status=${r.status} ${r.body?.error || ''}`);

r = await call(`/api/skin?username=${username}`, { headers: { Authorization: `Bearer ${tokenFriend}` } });
check('friend can load skin', r.status === 200 && r.body.skin?.data?.startsWith('data:image/png;base64,'), `status=${r.status}`);

r = await call('/api/skins', { headers: { Authorization: `Bearer ${tokenFriend}` } });
check('skins bundle', r.status === 200 && Boolean(r.body.skins?.[username.toLowerCase()]), `status=${r.status}`);

r = await call('/api/skin', {
  method: 'POST',
  headers: { Authorization: `Bearer ${token}` },
  body: JSON.stringify({ data: 'not-a-png', model: 'wide' })
});
check('reject bad skin', r.status === 400, `status=${r.status}`);

const failed = results.filter((x) => !x.ok);
console.log(`\n${results.length - failed.length}/${results.length} passed`);
if (failed.length) process.exit(1);
