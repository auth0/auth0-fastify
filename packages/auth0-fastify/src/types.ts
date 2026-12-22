import type {
  FastifyReply,
  FastifyRequest,
  RawServerBase,
  RawRequestDefaultExpression,
  RawReplyDefaultExpression,
  RawServerDefault,
  RouteGenericInterface,
} from 'fastify';
export type { DiscoveryCacheOptions } from '@auth0/auth0-server-js';
import type { LogoutTokenClaims, StateData } from '@auth0/auth0-server-js';

/**
 * Options for accessing the Fastify request and reply objects.
 * These are used in store implementations to interact with cookies and sessions.
 * 
 * FastifyInstance is a generic interface itself, whose generics represent the underlying server, request and reply types.
 * By including these in the StoreOptions generics, we ensure that `StoreOptions` is aware of the underlying server type (e.g., HTTP/1.1, HTTP/2, etc.).
 * 
 * @remarks The generics default to the values used by a standard Fastify instance.
 *
 * @category Session Stores & Cookies
 */
export interface StoreOptions<
  RawServer extends RawServerBase = RawServerDefault,
  RawRequest extends RawRequestDefaultExpression<RawServer> = RawRequestDefaultExpression<RawServer>,
  RawReply extends RawReplyDefaultExpression<RawServer> = RawReplyDefaultExpression<RawServer>
> {
  /**
   * The Fastify request that triggered the store operation. Use it to read incoming cookies and headers.
   */
  request: FastifyRequest<RouteGenericInterface, RawServer, RawRequest>;
  /**
   * The Fastify reply for the same request. Use it to write cookies on the response.
   */
  reply: FastifyReply<RouteGenericInterface, RawServer, RawRequest, RawReply>;
}

/**
 * A server-side store for session data, for apps that keep sessions in a database or cache instead of in the cookie.
 *
 * Pass an implementation as `sessionStore` in the plugin options. The session cookie then holds only an
 * encrypted session identifier, and the session data is kept in your store under that identifier.
 *
 * @example
 * ```ts
 * const sessions = new Map<string, StateData>();
 *
 * const sessionStore: SessionStore = {
 *   async get(id) { return sessions.get(id); },
 *   async set(id, data) { sessions.set(id, data); },
 *   async delete(id) { sessions.delete(id); },
 *   async deleteByLogoutToken(claims) {
 *     // Remove every session that matches the `sid` or `sub` in the logout token.
 *   },
 * };
 * ```
 *
 * @category Session Stores & Cookies
 */
export interface SessionStore<
  RawServer extends RawServerBase = RawServerDefault,
  RawRequest extends RawRequestDefaultExpression<RawServer> = RawRequestDefaultExpression<RawServer>,
  RawReply extends RawReplyDefaultExpression<RawServer> = RawReplyDefaultExpression<RawServer>
> {
  /**
   * Deletes the session stored under the given identifier.
   *
   * @param identifier - The session identifier read from the session cookie.
   * @returns A promise that resolves once the session has been removed.
   */
  delete(identifier: string): Promise<void>;
  /**
   * Stores the session data under the given identifier, replacing any existing entry.
   *
   * @param identifier - The session identifier read from the session cookie.
   * @param stateData - The session data to store.
   * @returns A promise that resolves once the session has been saved.
   */
  set(identifier: string, stateData: StateData): Promise<void>;
  /**
   * Reads the session stored under the given identifier.
   *
   * @param identifier - The session identifier read from the session cookie.
   * @returns The stored session data, or `undefined` if there is no session for that identifier.
   */
  get(identifier: string): Promise<StateData | undefined>;
  /**
   * Deletes the sessions that a back-channel logout token refers to.
   *
   * Called when Auth0 sends a logout token to the back-channel logout route.
   *
   * @param claims - The verified claims of the logout token, which identify the session or user to sign out.
   * @param options - The Fastify request and reply for the back-channel logout call.
   * @returns A promise that resolves once the matching sessions have been removed.
   */
  deleteByLogoutToken(
    claims: LogoutTokenClaims,
    options?: StoreOptions<RawServer, RawRequest, RawReply> | undefined
  ): Promise<void>;
}

/**
 * Settings for the session cookie.
 *
 * @category Configuration
 */
export interface SessionCookieOptions {
  /**
   * The name of the session cookie.
   *
   * Default: `__a0_session`.
   */
  name?: string;
  /**
   * The sameSite attribute of the session cookie.
   *
   * Default: `lax`.
   */
  sameSite?: 'strict' | 'lax' | 'none';
  /**
   * The secure attribute of the session cookie.
   *
   * Default: depends on the protocol of the application's base URL. If the protocol is `https`, then `true`, otherwise `false`.
   */
  secure?: boolean;
}

/**
 * Settings that control how long a session lasts and how its cookie is set.
 *
 * Pass it as `sessionConfiguration` in the plugin options.
 *
 * @category Configuration
 */
export interface SessionConfiguration {
  /**
   * A boolean indicating whether rolling sessions should be used or not.
   *
   * When enabled, the session will continue to be extended as long as it is used within the inactivity duration.
   * Once the upper bound, set via the `absoluteDuration`, has been reached, the session will no longer be extended.
   *
   * Default: `true`.
   */
  rolling?: boolean;
  /**
   * The absolute duration after which the session will expire. The value must be specified in seconds..
   *
   * Once the absolute duration has been reached, the session will no longer be extended.
   *
   * Default: 3 days.
   */
  absoluteDuration?: number;
  /**
   * The duration of inactivity after which the session will expire. The value must be specified in seconds.
   *
   * The session will be extended as long as it was active before the inactivity duration has been reached.
   *
   * Default: 1 day.
   */
  inactivityDuration?: number;

  /**
   * The options for the session cookie.
   */
  cookie?: SessionCookieOptions;
}
