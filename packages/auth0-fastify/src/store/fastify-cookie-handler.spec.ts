// The handler must read its own writes: @fastify/cookie only fills `request.cookies` from the incoming Cookie
// header, so without this a cookie set earlier in the same request would be invisible to a later read.
import { expect, test, vi } from 'vitest';
import fastifyCookie from '@fastify/cookie';
import Fastify from 'fastify';
import { StatefulStateStore, StatelessStateStore } from '@auth0/auth0-server-js';
import type { CookieHandler, SessionStore, StateData } from '@auth0/auth0-server-js';
import { FastifyCookieHandler } from './fastify-cookie-handler.js';
import { MissingStoreOptionsError } from '../errors/index.js';
import type { StoreOptions } from '../types.js';

/**
 * Stands in for `{ request, reply }`. `cookies` is what @fastify/cookie parsed from the Cookie header, or
 * `undefined` when the request has no parsed cookies at all.
 */
function fakeStore(cookies: Record<string, string> | undefined) {
  const request = { cookies };
  const reply = { setCookie: vi.fn(), clearCookie: vi.fn() };
  return { request, reply, store: { request, reply } as unknown as StoreOptions };
}

/** What the browser holds after it has applied every Set-Cookie and clear call the response made, in order. */
function browserJar(initial: Record<string, string>, reply: ReturnType<typeof fakeStore>['reply']) {
  const calls = [
    ...(reply.setCookie.mock.calls as Array<[string, string]>).map(([name, value], i) => ({
      order: reply.setCookie.mock.invocationCallOrder[i]!,
      name,
      value: value as string | undefined,
    })),
    ...(reply.clearCookie.mock.calls as Array<[string]>).map(([name], i) => ({
      order: reply.clearCookie.mock.invocationCallOrder[i]!,
      name,
      value: undefined,
    })),
  ].sort((a, b) => a.order - b.order);

  const jar = { ...initial };
  for (const { name, value } of calls) {
    if (value === undefined) {
      delete jar[name];
    } else {
      jar[name] = value;
    }
  }
  return jar;
}

// Typed as the interface the state stores call, which is also how the stores pass their cookie options on delete.
const handler: CookieHandler<StoreOptions> = new FastifyCookieHandler();

test('getCookie returns a value written by setCookie in the same request', () => {
  const { store } = fakeStore({});

  handler.setCookie('s', 'new', {}, store);

  expect(handler.getCookie('s', store)).toBe('new');
});

test('getCookie returns the new value when setCookie overwrites a cookie the browser sent', () => {
  const { store } = fakeStore({ s: 'old' });

  handler.setCookie('s', 'new', {}, store);

  expect(handler.getCookie('s', store)).toBe('new');
});

test('getCookies includes a value written by setCookie', () => {
  const { store } = fakeStore({ other: 'x' });

  handler.setCookie('s', 'new', {}, store);

  expect(handler.getCookies(store)).toEqual({ other: 'x', s: 'new' });
});

test('getCookie returns undefined after deleteCookie', () => {
  const { store } = fakeStore({ s: 'old' });

  handler.deleteCookie('s', store);

  expect(handler.getCookie('s', store)).toBeUndefined();
});

test('getCookies leaves out a cookie removed by deleteCookie', () => {
  const { store } = fakeStore({ s: 'old', other: 'x' });

  handler.deleteCookie('s', store);

  expect(handler.getCookies(store)).toEqual({ other: 'x' });
});

test('a cookie set and then deleted in one request cannot be read', () => {
  const { store, reply } = fakeStore({ s: 'old' });

  handler.setCookie('s', 'new', {}, store);
  handler.deleteCookie('s', store);

  expect(handler.getCookie('s', store)).toBeUndefined();
  expect(handler.getCookies(store)).toEqual({});
  expect(browserJar({ s: 'old' }, reply)).toEqual({});
});

test('a cookie deleted and then set again in one request reads the new value', () => {
  const { store, reply } = fakeStore({ s: 'old' });

  handler.deleteCookie('s', store);
  handler.setCookie('s', 'new', {}, store);

  expect(handler.getCookie('s', store)).toBe('new');
  expect(browserJar({ s: 'old' }, reply)).toEqual({ s: 'new' });
});

test.each([0, -1])(
  'setCookie with maxAge %i is a clear: a later read does not find the cookie, and the response still gets it',
  (maxAge) => {
    const { store, reply } = fakeStore({ s: 'old', other: 'x' });

    handler.setCookie('s', '', { maxAge }, store);

    expect(reply.setCookie).toHaveBeenCalledWith('s', '', { maxAge });
    expect(handler.getCookie('s', store)).toBeUndefined();
    expect(handler.getCookies(store)).toEqual({ other: 'x' });
  },
);

test('setCookie does not throw when request.cookies is undefined, and still writes the response', () => {
  const { store, reply } = fakeStore(undefined);

  expect(() => handler.setCookie('s', 'new', { path: '/' }, store)).not.toThrow();

  expect(reply.setCookie).toHaveBeenCalledWith('s', 'new', { path: '/' });
});

test('deleteCookie does not throw when request.cookies is undefined, and still clears the response cookie', () => {
  const { store, reply } = fakeStore(undefined);

  expect(() => handler.deleteCookie('s', store)).not.toThrow();

  expect(reply.clearCookie).toHaveBeenCalledWith('s');
});

test('deleteCookie of a name that was never set does not throw and leaves other cookies alone', () => {
  const { store, reply } = fakeStore({ other: 'x' });

  expect(() => handler.deleteCookie('never-set', store)).not.toThrow();

  expect(handler.getCookies(store)).toEqual({ other: 'x' });
  expect(reply.clearCookie).toHaveBeenCalledWith('never-set');
});

test('setCookie sends the same arguments to the response as before', () => {
  const { store, reply } = fakeStore({});
  const options = { httpOnly: true, sameSite: 'lax' as const, path: '/', maxAge: 60 };

  handler.setCookie('s', 'v', options, store);
  handler.setCookie('t', 'w', undefined, store);

  expect(reply.setCookie).toHaveBeenCalledTimes(2);
  expect(reply.setCookie).toHaveBeenNthCalledWith(1, 's', 'v', options);
  expect(reply.setCookie).toHaveBeenNthCalledWith(2, 't', 'w', {});
  expect(reply.clearCookie).not.toHaveBeenCalled();
});

test('deleteCookie sends the same arguments to the response as before', () => {
  const { store, reply } = fakeStore({ s: 'old' });

  // The state stores pass their cookie options as a third argument. The Fastify handler has never used them.
  handler.deleteCookie('s', store, { path: '/custom' });

  expect(reply.clearCookie).toHaveBeenCalledTimes(1);
  expect(reply.clearCookie).toHaveBeenCalledWith('s');
  expect(reply.setCookie).not.toHaveBeenCalled();
});

test('a write in one request is not visible to another request (real @fastify/cookie)', async () => {
  const app = Fastify();
  await app.register(fastifyCookie);
  app.get('/write', async (request, reply) => {
    handler.setCookie('s', 'new', {}, { request, reply });
    return reply.send({ readBack: handler.getCookie('s', { request, reply }) });
  });
  app.get('/read', async (request) => ({ cookies: handler.getCookies({ request } as unknown as StoreOptions) }));

  const written = await app.inject({ method: 'GET', url: '/write' });
  const other = await app.inject({ method: 'GET', url: '/read' });

  expect(written.json()).toEqual({ readBack: 'new' });
  expect(other.json()).toEqual({ cookies: {} });
  await app.close();
});

test('still throws MissingStoreOptionsError without storeOptions', () => {
  expect(() => handler.setCookie('s', 'v')).toThrow(MissingStoreOptionsError);
  expect(() => handler.getCookie('s')).toThrow(MissingStoreOptionsError);
  expect(() => handler.getCookies()).toThrow(MissingStoreOptionsError);
  expect(() => handler.deleteCookie('s')).toThrow(MissingStoreOptionsError);
});

// ─── Through the real state store ───────────────────────────────────────────────────────────────

const secret = '<secret>';
const sessionName = '__a0_session';

const sessionOfSize = (size: number): StateData => ({
  user: { sub: 'user_123' },
  idToken: '<id_token>',
  refreshToken: '<refresh_token>',
  // The session cookie is split into chunks of about 3 KB, so a large token makes a session of several chunks.
  tokenSets: [{ audience: 'default', accessToken: 'a'.repeat(size), scope: 'openid', expiresAt: 4_000_000_000 }],
  internal: { sid: '<sid>', createdAt: Math.floor(Date.now() / 1000) },
});

test('a session that shrinks inside one request leaves no orphan chunk for the next request', async () => {
  const sessionStore = new StatelessStateStore({ secret }, new FastifyCookieHandler());
  const { store, reply } = fakeStore({});
  const small = sessionOfSize(10);

  // First save: a session that needs several chunks. Second save in the same request: one chunk is enough.
  await sessionStore.set(sessionName, sessionOfSize(9000), false, store);
  const chunksAfterFirstSave = Object.keys(browserJar({}, reply));
  await sessionStore.set(sessionName, small, false, store);

  expect(chunksAfterFirstSave.length).toBeGreaterThan(1);

  // What the browser holds now is a single chunk, and the next request can read the session from it.
  const jar = browserJar({}, reply);
  expect(Object.keys(jar)).toEqual([`${sessionName}.0`]);

  const nextRequest = fakeStore(jar);
  expect(await sessionStore.get(sessionName, nextRequest.store)).toMatchObject(small);
});

test('the session store reads back the session it saved earlier in the same request', async () => {
  const sessionStore = new StatelessStateStore({ secret }, new FastifyCookieHandler());
  const { store } = fakeStore({});
  const state = sessionOfSize(10);

  await sessionStore.set(sessionName, state, false, store);

  expect(await sessionStore.get(sessionName, store)).toMatchObject(state);
});

test('the session store finds nothing after it deleted the session it saved earlier in the same request', async () => {
  const sessionStore = new StatelessStateStore({ secret }, new FastifyCookieHandler());
  const { store, reply } = fakeStore({});

  await sessionStore.set(sessionName, sessionOfSize(9000), false, store);
  await sessionStore.delete(sessionName, store);

  expect(await sessionStore.get(sessionName, store)).toBeUndefined();
  expect(browserJar({}, reply)).toEqual({});
});

test('a session that shrinks inside one request leaves only the small session in the browser (real @fastify/cookie)', async () => {
  const app = Fastify();
  await app.register(fastifyCookie);
  const sessionStore = new StatelessStateStore({ secret }, new FastifyCookieHandler());
  const small = sessionOfSize(10);
  app.get('/save', async (request, reply) => {
    // First save: a session that needs several chunks. Second save in the same request: one chunk is enough.
    await sessionStore.set(sessionName, sessionOfSize(9000), false, { request, reply });
    await sessionStore.set(sessionName, small, false, { request, reply });
    return reply.send({ ok: true });
  });
  app.get('/read', async (request, reply) => reply.send({ session: await sessionStore.get(sessionName, { request, reply }) }));

  const saved = await app.inject({ method: 'GET', url: '/save' });

  // The plugin keeps one Set-Cookie per name, so a chunk that was written and then cleared ends up cleared.
  const live = Object.fromEntries(saved.cookies.filter((c) => c.value !== '').map((c) => [c.name, c.value]));
  expect(Object.keys(live)).toEqual([`${sessionName}.0`]);

  // The next request, carrying the cookies the browser holds now, can read the small session.
  const next = await app.inject({ method: 'GET', url: '/read', cookies: live });
  expect(next.json().session).toMatchObject(JSON.parse(JSON.stringify(small)));
  await app.close();
});

test('a new login keeps its session cookie when the session is read again in the same request (stateful, real @fastify/cookie)', async () => {
  const app = Fastify();
  await app.register(fastifyCookie);
  const rows = new Map<string, StateData>();
  const rowStore = {
    get: async (id: string) => rows.get(id),
    set: async (id: string, data: StateData) => void rows.set(id, data),
    delete: async (id: string) => void rows.delete(id),
    deleteByLogoutToken: async () => {},
  } as unknown as SessionStore<StoreOptions>;
  const sessionStore = new StatefulStateStore({ secret, store: rowStore }, new FastifyCookieHandler());
  const earlier = sessionOfSize(10);
  const login = { ...sessionOfSize(10), refreshToken: 'RT-login' };
  app.get('/first-login', async (request, reply) => {
    await sessionStore.set(sessionName, earlier, false, { request, reply });
    return reply.send({ ok: true });
  });
  app.get('/login-again', async (request, reply) => {
    // The new login replaces the earlier session (removeIfExists), then the same request reads the session again.
    await sessionStore.set(sessionName, login, true, { request, reply });
    return reply.send({ session: await sessionStore.get(sessionName, { request, reply }) });
  });
  app.get('/read', async (request, reply) => reply.send({ session: await sessionStore.get(sessionName, { request, reply }) }));

  const first = await app.inject({ method: 'GET', url: '/first-login' });
  const firstCookies = Object.fromEntries(first.cookies.map((c) => [c.name, c.value]));
  const again = await app.inject({ method: 'GET', url: '/login-again', cookies: firstCookies });

  // The read in the same request finds the new session, and the response still sets the new cookie, not a clear.
  expect(again.json().session.refreshToken).toBe('RT-login');
  const live = Object.fromEntries(again.cookies.filter((c) => c.value !== '').map((c) => [c.name, c.value]));
  expect(Object.keys(live)).toEqual([sessionName]);

  const next = await app.inject({ method: 'GET', url: '/read', cookies: live });
  expect(next.json().session.refreshToken).toBe('RT-login');
  await app.close();
});
