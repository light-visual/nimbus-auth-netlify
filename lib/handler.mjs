import crypto from 'node:crypto';

const SESSION_DAYS = 30;
const MAX_BODY = 128 * 1024;
const NAME_RE = /^[A-Za-z0-9_]{3,16}$/;
const MIN_PASSWORD = 6;
const MAX_PASSWORD = 128;
const DAY = 24 * 60 * 60 * 1000;
const ACCOUNT_PREFIX = 'account/';
const SESSION_PREFIX = 'session/';

const FRIEND_LIMIT = 100;
const CHAT_LIMIT = 300;
const MAX_MESSAGE = 1000;
const SIGNAL_LIMIT = 100;
const SIGNAL_TTL = 10 * 60 * 1000;
const ONLINE_MS = 70 * 1000;

const SIGNAL_TYPES = new Set(['offer', 'answer', 'ice', 'end', 'decline']);

const CORS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, Authorization',
  'Access-Control-Max-Age': '86400'
};

const hits = new Map();

function hashPassword(password, salt) {
  return crypto.scryptSync(password, salt, 64).toString('hex');
}

/** Same UUID Minecraft derives for offline-mode players. */
function offlineUuid(name) {
  const bytes = crypto.createHash('md5').update(`OfflinePlayer:${name}`, 'utf8').digest();
  bytes[6] = (bytes[6] & 0x0f) | 0x30;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = bytes.toString('hex');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

function limited(key, max, windowMs) {
  const now = Date.now();
  const list = (hits.get(key) || []).filter((t) => now - t < windowMs);
  list.push(now);
  hits.set(key, list);
  return list.length > max;
}

function clientIp(req) {
  return (
    req.headers.get('x-nf-client-connection-ip') ||
    (req.headers.get('x-forwarded-for') || '').split(',')[0].trim() ||
    'unknown'
  );
}

function respond(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      ...CORS,
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store'
    }
  });
}

function checkCredentials({ username, password, repeat }, isRegister) {
  const name = String(username || '').trim();
  const pass = String(password || '');
  if (!NAME_RE.test(name)) {
    return { error: 'Ник: от 3 до 16 символов, только латиница, цифры и _' };
  }
  if (pass.length < MIN_PASSWORD || pass.length > MAX_PASSWORD) {
    return { error: `Пароль: от ${MIN_PASSWORD} до ${MAX_PASSWORD} символов` };
  }
  if (isRegister && pass !== String(repeat || '')) {
    return { error: 'Пароли не совпадают' };
  }
  return { name, pass };
}

function userView(record) {
  return {
    username: record.displayName,
    uuid: offlineUuid(record.displayName),
    createdAt: Number(record.createdAt)
  };
}

function bearer(req) {
  const header = req.headers.get('authorization') || '';
  if (!header.startsWith('Bearer ')) return null;
  return header.slice(7);
}

async function readJson(req) {
  const length = Number(req.headers.get('content-length') || 0);
  if (length > MAX_BODY) throw new Error('too large');
  const text = await req.text();
  if (Buffer.byteLength(text, 'utf8') > MAX_BODY) throw new Error('too large');
  if (!text) return {};
  try {
    return JSON.parse(text);
  } catch {
    throw new Error('bad json');
  }
}

function cleanList(value, limit = FRIEND_LIMIT) {
  const out = [];
  for (const item of Array.isArray(value) ? value : []) {
    const key = String(item || '').toLowerCase();
    if (key && !out.includes(key) && out.length < limit) out.push(key);
  }
  return out;
}

function emptyFriends() {
  return { friends: [], incoming: [], outgoing: [], updatedAt: 0 };
}

function emptyInbox() {
  return { chats: {}, updatedAt: 0 };
}

function pairPath(a, b) {
  return [a, b].sort().join('/');
}

function skinPreview(data) {
  return typeof data === 'string' && data.startsWith('data:image/png;base64,') ? data : null;
}

/**
 * store: {
 *   get(key) -> { data, etag } | null
 *   set(key, value, { onlyIfNew, onlyIfMatch }) -> { modified, etag }
 *   delete(key) -> void
 * }
 */
export function createHandler(store) {
  async function createSession(key) {
    const token = crypto.randomBytes(32).toString('base64url');
    const result = await store.set(
      SESSION_PREFIX + token,
      { key, expires: Date.now() + SESSION_DAYS * DAY },
      { onlyIfNew: true }
    );
    if (!result.modified) return createSession(key);
    return token;
  }

  async function mutateAccount(key, update) {
    for (let attempt = 0; attempt < 4; attempt += 1) {
      const entry = await store.get(ACCOUNT_PREFIX + key);
      if (!entry) return null;
      const next = update(entry.data);
      const result = await store.set(ACCOUNT_PREFIX + key, next, { onlyIfMatch: entry.etag });
      if (result.modified) return next;
    }
    return null;
  }

  async function mutate(key, update, initial) {
    for (let attempt = 0; attempt < 6; attempt += 1) {
      const entry = await store.get(key);
      const base = entry ? entry.data : initial;
      const next = update(base ? structuredClone(base) : base);
      if (next === null) return null;
      const result = entry
        ? await store.set(key, next, { onlyIfMatch: entry.etag })
        : await store.set(key, next, { onlyIfNew: true });
      if (result.modified) return next;
    }
    throw new Error('busy');
  }

  async function accountByKey(key) {
    const entry = await store.get(ACCOUNT_PREFIX + key);
    return entry ? entry.data : null;
  }

  async function publicUser(key) {
    const record = await accountByKey(key);
    if (!record) return null;
    return {
      username: record.displayName,
      key,
      uuid: offlineUuid(record.displayName)
    };
  }

  async function auth(req) {
    const token = bearer(req);
    if (!token) {
      return { error: respond({ ok: false, error: 'Сессия истекла, войди снова' }, 401) };
    }
    const sessionEntry = await store.get(SESSION_PREFIX + token);
    if (!sessionEntry) {
      return { error: respond({ ok: false, error: 'Сессия истекла, войди снова' }, 401) };
    }
    if (Number(sessionEntry.data.expires) <= Date.now()) {
      await store.delete(SESSION_PREFIX + token);
      return { error: respond({ ok: false, error: 'Сессия истекла, войди снова' }, 401) };
    }
    const accountEntry = await store.get(ACCOUNT_PREFIX + sessionEntry.data.key);
    if (!accountEntry) {
      return { error: respond({ ok: false, error: 'Сессия истекла, войди снова' }, 401) };
    }
    return {
      token,
      key: sessionEntry.data.key,
      account: accountEntry.data,
      user: userView(accountEntry.data)
    };
  }

  async function friendRecord(key) {
    const entry = await store.get('friends/' + key);
    return entry ? { ...emptyFriends(), ...entry.data } : emptyFriends();
  }

  async function acceptPair(a, b) {
    const now = Date.now();
    await mutate('friends/' + a, (record) => {
      const next = { ...emptyFriends(), ...record };
      next.friends = cleanList([...next.friends, b]);
      next.incoming = next.incoming.filter((item) => item !== b);
      next.outgoing = next.outgoing.filter((item) => item !== b);
      next.updatedAt = now;
      return next;
    }, emptyFriends());
    await mutate('friends/' + b, (record) => {
      const next = { ...emptyFriends(), ...record };
      next.friends = cleanList([...next.friends, a]);
      next.incoming = next.incoming.filter((item) => item !== a);
      next.outgoing = next.outgoing.filter((item) => item !== a);
      next.updatedAt = now;
      return next;
    }, emptyFriends());
  }

  async function removePair(a, b) {
    const now = Date.now();
    await mutate('friends/' + a, (record) => {
      const next = { ...emptyFriends(), ...record };
      next.friends = next.friends.filter((item) => item !== b);
      next.incoming = next.incoming.filter((item) => item !== b);
      next.outgoing = next.outgoing.filter((item) => item !== b);
      next.updatedAt = now;
      return next;
    }, emptyFriends());
    await mutate('friends/' + b, (record) => {
      const next = { ...emptyFriends(), ...record };
      next.friends = next.friends.filter((item) => item !== a);
      next.incoming = next.incoming.filter((item) => item !== a);
      next.outgoing = next.outgoing.filter((item) => item !== a);
      next.updatedAt = now;
      return next;
    }, emptyFriends());
  }

  function decodeSkin(data) {
    const source = String(data || '');
    const match = /^data:image\/png;base64,([A-Za-z0-9+/=]+)$/.exec(source);
    const base64 = match ? match[1] : source;
    if (!/^[A-Za-z0-9+/=]+$/.test(base64)) return null;
    let buffer;
    try {
      buffer = Buffer.from(base64, 'base64');
    } catch {
      return null;
    }
    if (buffer.length < 24 || buffer.length > 64 * 1024) return null;
    const signature = buffer.subarray(0, 8).toString('hex');
    if (signature !== '89504e470d0a1a0a') return null;
    const width = buffer.readUInt32BE(16);
    const height = buffer.readUInt32BE(20);
    if (width !== 64 || (height !== 64 && height !== 32)) return null;
    return { data: `data:image/png;base64,${base64}`, width, height };
  }

  return async function handler(req) {
    const method = req.method;
    const url = new URL(req.url);
    const path = url.pathname;

    if (method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: CORS });
    }

    try {
      if (method === 'GET' && path === '/api/health') {
        return respond({
          ok: true,
          service: 'light-visual-auth',
          version: 3,
          storage: 'netlify-blobs',
          features: ['accounts', 'friends', 'chat', 'calls', 'skins']
        });
      }

      if (method === 'GET' && path === '/api/version') {
        return respond({
          ok: true,
          launcher: '1.3.25',
          url: 'https://github.com/light-visual/nimbus-site/releases/latest',
          changelog: 'Друзья, чат, звонки и скины в лаунчере Light Visual'
        });
      }

      const now = Date.now();
      const ip = clientIp(req);

      if (method === 'POST' && path === '/api/register') {
        if (limited(`reg:${ip}`, 10, 60 * 60 * 1000)) {
          return respond({ ok: false, error: 'Слишком много регистраций с этого адреса, попробуй позже' }, 429);
        }
        const body = await readJson(req);
        const check = checkCredentials(body, true);
        if (check.error) return respond({ ok: false, error: check.error }, 400);

        const key = check.name.toLowerCase();
        const salt = crypto.randomBytes(16).toString('hex');
        const record = {
          displayName: check.name,
          salt,
          hash: hashPassword(check.pass, salt),
          createdAt: now,
          lastLogin: now,
          failedCount: 0,
          failedAt: 0
        };
        const result = await store.set(ACCOUNT_PREFIX + key, record, { onlyIfNew: true });
        if (!result.modified) {
          return respond({ ok: false, error: 'Этот ник уже занят' }, 409);
        }
        const token = await createSession(key);
        return respond({ ok: true, token, user: userView(record) }, 201);
      }

      if (method === 'POST' && path === '/api/login') {
        if (limited(`login:${ip}`, 60, 10 * 60 * 1000)) {
          return respond({ ok: false, error: 'Слишком много запросов, подожди несколько минут' }, 429);
        }
        const body = await readJson(req);
        const check = checkCredentials(body, false);
        if (check.error) return respond({ ok: false, error: check.error }, 400);

        const key = check.name.toLowerCase();
        const entry = await store.get(ACCOUNT_PREFIX + key);
        if (!entry) {
          return respond({ ok: false, error: 'Неверный ник или пароль' }, 401);
        }

        const record = entry.data;
        const failedAt = Number(record.failedAt || 0);
        const windowStart = now - 15 * 60 * 1000;
        if (failedAt > windowStart && Number(record.failedCount) >= 8) {
          return respond({ ok: false, error: 'Слишком много неверных попыток. Подожди 15 минут' }, 429);
        }

        const given = Buffer.from(hashPassword(check.pass, record.salt), 'hex');
        const expected = Buffer.from(record.hash, 'hex');
        if (given.length !== expected.length || !crypto.timingSafeEqual(given, expected)) {
          await mutateAccount(key, (current) => {
            const within = Number(current.failedAt || 0) > windowStart;
            return {
              ...current,
              failedCount: within ? Number(current.failedCount || 0) + 1 : 1,
              failedAt: now
            };
          });
          return respond({ ok: false, error: 'Неверный ник или пароль' }, 401);
        }

        await mutateAccount(key, (current) => ({
          ...current,
          failedCount: 0,
          failedAt: 0,
          lastLogin: now
        }));
        const token = await createSession(key);
        return respond({ ok: true, token, user: userView(record) });
      }

      if (method === 'GET' && path === '/api/me') {
        const session = await auth(req);
        if (session.error) return session.error;
        return respond({ ok: true, user: session.user });
      }

      if (method === 'POST' && path === '/api/logout') {
        const token = bearer(req);
        if (token) await store.delete(SESSION_PREFIX + token);
        return respond({ ok: true });
      }

      // ---------------------------------------------------------------- friends

      if (method === 'GET' && path === '/api/friends') {
        const session = await auth(req);
        if (session.error) return session.error;
        const { key } = session;
        const record = await friendRecord(key);
        const inboxEntry = await store.get('inbox/' + key);
        const inbox = inboxEntry ? { ...emptyInbox(), ...inboxEntry.data } : emptyInbox();
        const onlineNow = Date.now();

        const friends = [];
        for (const friendKey of record.friends) {
          const account = await accountByKey(friendKey);
          if (!account) continue;
          const presence = await store.get('presence/' + friendKey);
          const lastSeen = presence ? Number(presence.data.at || 0) : 0;
          const chat = inbox.chats[friendKey];
          friends.push({
            username: account.displayName,
            uuid: offlineUuid(account.displayName),
            online: lastSeen > 0 && onlineNow - lastSeen < ONLINE_MS,
            lastSeen,
            unread: Number(chat?.unread || 0),
            lastMessage: chat ? String(chat.lastText || '') : '',
            lastMessageAt: Number(chat?.lastAt || 0)
          });
        }

        const incoming = [];
        for (const friendKey of record.incoming) {
          const user = await publicUser(friendKey);
          if (user) incoming.push(user);
        }
        const outgoing = [];
        for (const friendKey of record.outgoing) {
          const user = await publicUser(friendKey);
          if (user) outgoing.push(user);
        }

        friends.sort((a, b) => Number(b.online) - Number(a.online) || a.username.localeCompare(b.username));
        return respond({
          ok: true,
          friends,
          incoming,
          outgoing,
          unread: friends.reduce((sum, item) => sum + item.unread, 0)
        });
      }

      if (method === 'GET' && path === '/api/user') {
        const session = await auth(req);
        if (session.error) return session.error;
        const name = String(url.searchParams.get('name') || '').trim();
        if (!NAME_RE.test(name)) return respond({ ok: false, error: 'Ник: от 3 до 16 символов' }, 400);
        const key = name.toLowerCase();
        const user = await publicUser(key);
        if (!user) return respond({ ok: false, error: 'Игрок с таким ником не найден' }, 404);
        const mine = await friendRecord(session.key);
        const presence = await store.get('presence/' + key);
        return respond({
          ok: true,
          user: {
            ...user,
            online: Boolean(presence && Date.now() - Number(presence.data.at || 0) < ONLINE_MS),
            isFriend: mine.friends.includes(key),
            incoming: mine.incoming.includes(key),
            outgoing: mine.outgoing.includes(key)
          }
        });
      }

      if (method === 'POST' && path === '/api/friends/request') {
        const session = await auth(req);
        if (session.error) return session.error;
        if (limited(`friend:${session.key}`, 20, 60 * 60 * 1000)) {
          return respond({ ok: false, error: 'Слишком много заявок, попробуй позже' }, 429);
        }
        const body = await readJson(req);
        const name = String(body.username || '').trim();
        if (!NAME_RE.test(name)) return respond({ ok: false, error: 'Ник: от 3 до 16 символов' }, 400);
        const targetKey = name.toLowerCase();
        if (targetKey === session.key) {
          return respond({ ok: false, error: 'Нельзя добавить самого себя' }, 400);
        }
        const target = await publicUser(targetKey);
        if (!target) return respond({ ok: false, error: 'Игрок с таким ником не найден' }, 404);

        const mine = await friendRecord(session.key);
        if (mine.friends.includes(targetKey)) {
          return respond({ ok: true, already: true, user: target });
        }
        if (mine.incoming.includes(targetKey)) {
          await acceptPair(session.key, targetKey);
          return respond({ ok: true, accepted: true, user: target });
        }
        if (mine.outgoing.includes(targetKey)) {
          return respond({ ok: true, pending: true, user: target });
        }

        await mutate('friends/' + session.key, (record) => {
          const next = { ...emptyFriends(), ...record };
          next.outgoing = cleanList([...next.outgoing, targetKey]);
          next.updatedAt = Date.now();
          return next;
        }, emptyFriends());
        await mutate('friends/' + targetKey, (record) => {
          const next = { ...emptyFriends(), ...record };
          next.incoming = cleanList([...next.incoming, session.key]);
          next.updatedAt = Date.now();
          return next;
        }, emptyFriends());
        return respond({ ok: true, pending: true, user: target });
      }

      if (method === 'POST' && path === '/api/friends/accept') {
        const session = await auth(req);
        if (session.error) return session.error;
        const body = await readJson(req);
        const targetKey = String(body.username || '').trim().toLowerCase();
        const mine = await friendRecord(session.key);
        if (!mine.incoming.includes(targetKey)) {
          return respond({ ok: false, error: 'Заявки от этого игрока нет' }, 404);
        }
        await acceptPair(session.key, targetKey);
        return respond({ ok: true, user: await publicUser(targetKey) });
      }

      if (method === 'POST' && path === '/api/friends/decline') {
        const session = await auth(req);
        if (session.error) return session.error;
        const body = await readJson(req);
        const targetKey = String(body.username || '').trim().toLowerCase();
        await mutate('friends/' + session.key, (record) => {
          const next = { ...emptyFriends(), ...record };
          next.incoming = next.incoming.filter((item) => item !== targetKey);
          next.outgoing = next.outgoing.filter((item) => item !== targetKey);
          next.updatedAt = Date.now();
          return next;
        }, emptyFriends());
        await mutate('friends/' + targetKey, (record) => {
          const next = { ...emptyFriends(), ...record };
          next.incoming = next.incoming.filter((item) => item !== session.key);
          next.outgoing = next.outgoing.filter((item) => item !== session.key);
          next.updatedAt = Date.now();
          return next;
        }, emptyFriends());
        return respond({ ok: true });
      }

      if (method === 'POST' && path === '/api/friends/remove') {
        const session = await auth(req);
        if (session.error) return session.error;
        const body = await readJson(req);
        const targetKey = String(body.username || '').trim().toLowerCase();
        if (!targetKey) return respond({ ok: false, error: 'Укажи ник' }, 400);
        await removePair(session.key, targetKey);
        return respond({ ok: true });
      }

      if (method === 'POST' && path === '/api/presence') {
        const session = await auth(req);
        if (session.error) return session.error;
        await store.set('presence/' + session.key, { at: Date.now() });
        return respond({ ok: true });
      }

      // ------------------------------------------------------------------- chat

      if (method === 'GET' && path === '/api/chat') {
        const session = await auth(req);
        if (session.error) return session.error;
        const withName = String(url.searchParams.get('with') || '').trim().toLowerCase();
        if (!NAME_RE.test(withName)) return respond({ ok: false, error: 'Некорректный ник' }, 400);
        const mine = await friendRecord(session.key);
        if (!mine.friends.includes(withName) && withName !== session.key) {
          return respond({ ok: false, error: 'Этот игрок не у тебя в друзьях' }, 403);
        }
        const entry = await store.get('chat/' + pairPath(session.key, withName));
        const messages = entry && Array.isArray(entry.data.messages) ? entry.data.messages : [];
        return respond({ ok: true, messages: messages.slice(-100) });
      }

      if (method === 'POST' && path === '/api/chat') {
        const session = await auth(req);
        if (session.error) return session.error;
        if (limited(`chat:${session.key}`, 40, 60 * 1000)) {
          return respond({ ok: false, error: 'Слишком часто. Подожди минуту' }, 429);
        }
        const body = await readJson(req);
        const to = String(body.to || '').trim().toLowerCase();
        const text = String(body.text || '').trim();
        if (!NAME_RE.test(to)) return respond({ ok: false, error: 'Некорректный получатель' }, 400);
        if (!text) return respond({ ok: false, error: 'Сообщение пустое' }, 400);
        if (text.length > MAX_MESSAGE) {
          return respond({ ok: false, error: `Сообщение длиннее ${MAX_MESSAGE} символов` }, 400);
        }
        const mine = await friendRecord(session.key);
        if (!mine.friends.includes(to)) {
          return respond({ ok: false, error: 'Этот игрок не у тебя в друзьях' }, 403);
        }

        const at = Date.now();
        const id = crypto.randomBytes(8).toString('hex');
        const message = { id, from: session.key, to, text, at };
        await mutate('chat/' + pairPath(session.key, to), (record) => {
          const next = record && Array.isArray(record.messages) ? record : { messages: [] };
          next.messages.push(message);
          if (next.messages.length > CHAT_LIMIT) next.messages = next.messages.slice(-CHAT_LIMIT);
          return next;
        }, { messages: [] });

        await mutate('inbox/' + session.key, (record) => {
          const next = { ...emptyInbox(), ...record };
          next.chats = { ...next.chats };
          next.chats[to] = { unread: 0, lastAt: at, lastText: text.slice(0, 80), from: session.key };
          next.updatedAt = at;
          return next;
        }, emptyInbox());
        await mutate('inbox/' + to, (record) => {
          const next = { ...emptyInbox(), ...record };
          next.chats = { ...next.chats };
          const current = next.chats[session.key] || { unread: 0 };
          next.chats[session.key] = {
            unread: Number(current.unread || 0) + 1,
            lastAt: at,
            lastText: text.slice(0, 80),
            from: session.key
          };
          next.updatedAt = at;
          return next;
        }, emptyInbox());

        return respond({ ok: true, message }, 201);
      }

      if (method === 'POST' && path === '/api/chat/read') {
        const session = await auth(req);
        if (session.error) return session.error;
        const body = await readJson(req);
        const withName = String(body.with || '').trim().toLowerCase();
        if (!withName) return respond({ ok: false, error: 'Укажи ник' }, 400);
        await mutate('inbox/' + session.key, (record) => {
          const next = { ...emptyInbox(), ...record };
          if (!next.chats[withName]) return next;
          next.chats = { ...next.chats };
          next.chats[withName] = { ...next.chats[withName], unread: 0 };
          return next;
        }, emptyInbox());
        return respond({ ok: true });
      }

      // ------------------------------------------------------------------ calls

      if (method === 'POST' && path === '/api/signal') {
        const session = await auth(req);
        if (session.error) return session.error;
        if (limited(`signal:${session.key}`, 240, 60 * 1000)) {
          return respond({ ok: false, error: 'Слишком много сигналов' }, 429);
        }
        const body = await readJson(req);
        const to = String(body.to || '').trim().toLowerCase();
        const type = String(body.type || '');
        const callId = String(body.callId || '').slice(0, 64);
        if (!NAME_RE.test(to)) return respond({ ok: false, error: 'Некорректный получатель' }, 400);
        if (!SIGNAL_TYPES.has(type)) return respond({ ok: false, error: 'Неизвестный тип сигнала' }, 400);
        if (!callId) return respond({ ok: false, error: 'Нет идентификатора звонка' }, 400);
        const mine = await friendRecord(session.key);
        if (!mine.friends.includes(to)) {
          return respond({ ok: false, error: 'Этот игрок не у тебя в друзьях' }, 403);
        }

        const record = await mutate('signals/' + to, (current) => {
          const next = current && Array.isArray(current.messages) ? current : { messages: [] };
          const lastAt = next.messages.length ? Number(next.messages[next.messages.length - 1].at || 0) : 0;
          const at = Math.max(Date.now(), lastAt + 1);
          next.messages.push({
            id: crypto.randomBytes(8).toString('hex'),
            from: session.key,
            to,
            type,
            callId,
            data: body.data === undefined ? null : body.data,
            at
          });
          next.messages = next.messages.filter((item) => Date.now() - Number(item.at || 0) < SIGNAL_TTL).slice(-SIGNAL_LIMIT);
          return next;
        }, { messages: [] });
        const message = record.messages[record.messages.length - 1];
        return respond({ ok: true, message }, 201);
      }

      if (method === 'GET' && path === '/api/signal') {
        const session = await auth(req);
        if (session.error) return session.error;
        const after = Number(url.searchParams.get('after') || 0) || 0;
        const record = await mutate('signals/' + session.key, (current) => {
          const next = current && Array.isArray(current.messages) ? current : { messages: [] };
          next.messages = next.messages
            .filter((item) => Date.now() - Number(item.at || 0) < SIGNAL_TTL)
            .slice(-SIGNAL_LIMIT);
          return next;
        }, { messages: [] });
        const messages = record.messages.filter((item) => Number(item.at || 0) > after);
        return respond({ ok: true, messages, now: Date.now() });
      }

      // ------------------------------------------------------------------ skins

      if (method === 'POST' && path === '/api/skin') {
        const session = await auth(req);
        if (session.error) return session.error;
        const body = await readJson(req);
        const skin = decodeSkin(body.data);
        if (!skin) {
          return respond({ ok: false, error: 'Нужен PNG 64×64 или 64×32' }, 400);
        }
        const model = body.model === 'slim' ? 'slim' : 'wide';
        const updatedAt = Date.now();
        await store.set('skin/' + session.key, { ...skin, model, updatedAt });
        return respond({ ok: true, skin: { data: skin.data, model, updatedAt } });
      }

      if (method === 'GET' && path === '/api/skin') {
        const session = await auth(req);
        if (session.error) return session.error;
        const name = String(url.searchParams.get('username') || '').trim().toLowerCase();
        if (!NAME_RE.test(name)) return respond({ ok: false, error: 'Некорректный ник' }, 400);
        const mine = await friendRecord(session.key);
        if (name !== session.key && !mine.friends.includes(name)) {
          return respond({ ok: false, error: 'Нет доступа к скину' }, 403);
        }
        const entry = await store.get('skin/' + name);
        if (!entry) return respond({ ok: false, error: 'Скин не выбран' }, 404);
        return respond({ ok: true, skin: entry.data });
      }

      if (method === 'GET' && path === '/api/skins') {
        const session = await auth(req);
        if (session.error) return session.error;
        const mine = await friendRecord(session.key);
        const result = {};
        for (const key of [session.key, ...mine.friends]) {
          const entry = await store.get('skin/' + key);
          if (entry) {
            const user = key === session.key ? session.user : await publicUser(key);
            if (user) result[key] = { username: user.username, ...entry.data };
          }
        }
        return respond({ ok: true, skins: result });
      }

      return respond({ ok: false, error: 'Нет такого адреса' }, 404);
    } catch (error) {
      if (error.message === 'bad json' || error.message === 'too large') {
        return respond({ ok: false, error: 'Некорректный запрос' }, 400);
      }
      if (error.message === 'busy') {
        return respond({ ok: false, error: 'Сервер занят, попробуй ещё раз' }, 503);
      }
      console.error('[auth]', error);
      return respond({ ok: false, error: 'Внутренняя ошибка сервера' }, 500);
    }
  };
}
