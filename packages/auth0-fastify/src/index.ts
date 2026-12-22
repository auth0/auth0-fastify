import type {
  FastifyInstance,
  FastifyRequest,
  RouteGenericInterface,
  RawServerBase,
  RawRequestDefaultExpression,
  RawReplyDefaultExpression,
  RawServerDefault,
} from 'fastify';
import fp from 'fastify-plugin';
import { CookieTransactionStore, ServerClient, StatelessStateStore, StatefulStateStore } from '@auth0/auth0-server-js';
import type { DomainResolver } from '@auth0/auth0-server-js';
import type { DiscoveryCacheOptions, SessionConfiguration, SessionStore, StoreOptions } from './types.js';
import { createRouteUrl, toSafeRedirect } from './utils.js';
import { FastifyCookieHandler } from './store/fastify-cookie-handler.js';

export * from './types.js';
export { MissingStoreOptionsError } from './errors/index.js';
export type { DomainResolver } from '@auth0/auth0-server-js';
export type {
  LoginWithCustomTokenExchangeOptions,
  CustomTokenExchangeOptions,
  LoginWithCustomTokenExchangeResult,
  TokenResponse,
  ActClaim,
  RequestSessionTransferTokenOptions,
  SessionTransferActor,
  SessionTransferTokenResult,
  BuildSessionTransferRedirectOptions,
} from '@auth0/auth0-server-js';
export { CookieTransactionStore } from '@auth0/auth0-server-js';
export {
  TokenExchangeError,
  TokenExchangeErrorCode,
  MissingClientAuthError,
  MissingRequiredArgumentError,
  InvalidConfigurationError,
  OrganizationValidationError,
} from '@auth0/auth0-server-js';
export {
  PasskeyRegisterError,
  PasskeyChallengeError,
  PasskeyGetTokenError,
  MissingTransactionError,
  SessionExpiredError,
  isMfaRequiredError,
} from '@auth0/auth0-server-js';
export type {
  PasskeyRegisterOptions,
  PasskeyStartSignupResult,
  PasskeyStartLoginResult,
  PasskeyChallengeOptions,
  PasskeyCompleteOptions,
  PasskeyGetTokenResult,
  PasskeyCredentialResponse,
  PasskeyCreationOptions,
  PasskeyRequestOptions,
  PasskeyVerificationCodes,
  PasskeyVerificationIdentifier,
  PasskeyDeliveryMethod,
  PasskeyApiErrorResponse,
  PasskeyGetTokenApiErrorResponse,
} from '@auth0/auth0-server-js';

declare module 'fastify' {
  /**
   * FastifyInstance is a generic interface, whose generics represent the underlying server, request and reply types.
   * By extending the interface with the same generics, we ensure that the `auth0Client` property is aware
   * of the underlying server type (e.g., HTTP/1.1, HTTP/2, etc.).
   *
   * @remarks The generics default to the values used by a standard Fastify instance.
   */
  interface FastifyInstance<
    RawServer extends RawServerBase = RawServerDefault,
    RawRequest extends RawRequestDefaultExpression<RawServer> = RawRequestDefaultExpression<RawServer>,
    RawReply extends RawReplyDefaultExpression<RawServer> = RawReplyDefaultExpression<RawServer>
  > {
    /**
     * The Auth0 Server Client instance attached to the Fastify instance.
     * This client is used to interact with Auth0 for authentication and session management.
     *
     * We pass-through the FastifyInstance generics to ensure compatibility with different server types.
     */
    auth0Client: ServerClient<StoreOptions<RawServer, RawRequest, RawReply>> | undefined;
  }
}

const assertAppBaseUrl = (value: string): string => {
  try {
    new URL(value);
  } catch {
    throw new Error('appBaseUrl must be an absolute URL.');
  }
  return value;
};

const getHeaderValue = (value: string | string[] | undefined): string | undefined =>
  Array.isArray(value) ? value[0] : value;

/**
 * Normalizes a query-string value to a single trimmed string.
 *
 * Fastify's default query parser turns a repeated key (`?a=1&a=2`) into an array, so a value
 * that is a `string` in the route's type can still arrive as `string[]` at runtime. Taking the
 * first entry mirrors how header values are normalized above and keeps a duplicated parameter
 * from throwing. Returns `undefined` for a missing or blank value, so callers can treat
 * "absent" and "present but empty" the same way.
 */
const getQueryValue = (value: string | string[] | undefined): string | undefined => {
  const first = Array.isArray(value) ? value[0] : value;
  const trimmed = first?.trim();
  return trimmed ? trimmed : undefined;
};

const inferAppBaseUrlFromRequest = <
  RawServer extends RawServerBase = RawServerDefault,
  RawRequest extends RawRequestDefaultExpression<RawServer> = RawRequestDefaultExpression<RawServer>
>(
  request: FastifyRequest<RouteGenericInterface, RawServer, RawRequest>
): string => {
  const hostHeader = getHeaderValue(request.headers['x-forwarded-host']) ?? getHeaderValue(request.headers.host);
  if (!hostHeader) {
    throw new Error('Unable to infer appBaseUrl: missing host header.');
  }

  const forwardedProto = getHeaderValue(request.headers['x-forwarded-proto']);
  const protocol = (forwardedProto ?? request.protocol).toString().split(',')[0]?.trim();
  if (!protocol) {
    throw new Error('Unable to infer appBaseUrl: missing protocol.');
  }

  return assertAppBaseUrl(`${protocol}://${hostHeader}`);
};

/**
 * The options that every configuration of the plugin accepts, whether the Auth0 domain is fixed or resolved per
 * request. {@link Auth0FastifyOptions} adds the `domain` and `appBaseUrl` rules on top.
 *
 * @category Configuration
 */
export type Auth0FastifyCommonOptions<
  RawServer extends RawServerBase = RawServerDefault,
  RawRequest extends RawRequestDefaultExpression<RawServer> = RawRequestDefaultExpression<RawServer>,
  RawReply extends RawReplyDefaultExpression<RawServer> = RawReplyDefaultExpression<RawServer>
> = {
  /**
   * The client ID of the Auth0 application.
   */
  clientId: string;
  /**
   * The client secret of the Auth0 application.
   * Provide either `clientSecret` or `clientAssertionSigningKey` to authenticate the application.
   */
  clientSecret?: string;
  /**
   * The private key used to sign the client assertion, as an alternative to `clientSecret`.
   */
  clientAssertionSigningKey?: string | CryptoKey;
  /**
   * The algorithm used with `clientAssertionSigningKey`.
   * Defaults to `RS256`.
   */
  clientAssertionSigningAlg?: string;
  /**
   * The identifier of the API the access token is requested for.
   * Set it to get an access token for that API.
   */
  audience?: string;

  /**
   * Whether to send the authorization request as a Pushed Authorization Request (PAR).
   */
  pushedAuthorizationRequests?: boolean;

  /**
   * A long, random secret used to encrypt the session and transaction cookies.
   */
  sessionSecret: string;
  /**
   * A server-side session store. When omitted, the session is kept in an encrypted cookie.
   */
  sessionStore?: SessionStore<RawServer, RawRequest, RawReply>;
  /**
   * How long sessions last and how the session cookie is set.
   */
  sessionConfiguration?: SessionConfiguration;
  /**
   * Whether to mount the default routes for login, callback, logout and back-channel logout.
   * Defaults to true.
   */
  mountRoutes?: boolean;
  /**
   * Whether to mount the routes for account linking and unlinking.
   * Defaults to false.
   */
  mountConnectRoutes?: boolean;
  /**
   * Optional, custom Fetch implementation to use.
   */
  customFetch?: typeof fetch;
  /**
   * Optional discovery cache configuration for OIDC metadata and JWKS fetchers.
   * TTL is in seconds. Defaults to the ServerClient defaults when omitted.
   */
  discoveryCache?: DiscoveryCacheOptions;

  /**
   * Overrides for the paths of the routes the plugin mounts.
   */
  routes?: {
    /** The login route. Defaults to `/auth/login`. */
    login?: string;
    /** The route Auth0 redirects back to after login. Defaults to `/auth/callback`. */
    callback?: string;
    /** The logout route. Defaults to `/auth/logout`. */
    logout?: string;
    /** The route that receives back-channel logout tokens from Auth0. Defaults to `/auth/backchannel-logout`. */
    backchannelLogout?: string;
    /** The route that starts account linking. Defaults to `/auth/connect`. */
    connect?: string;
    /** The route Auth0 redirects back to after account linking. Defaults to `/auth/connect/callback`. */
    connectCallback?: string;
    /** The route that starts account unlinking. Defaults to `/auth/unconnect`. */
    unconnect?: string;
    /** The route Auth0 redirects back to after account unlinking. Defaults to `/auth/unconnect/callback`. */
    unconnectCallback?: string;
  };
};

/**
 * The options for the Auth0 Fastify plugin.
 *
 * Pass the Auth0 `domain` as a string together with `appBaseUrl`, or pass a resolver function as `domain` to pick
 * the Auth0 domain per request (multiple custom domains). With a resolver, `appBaseUrl` is optional.
 *
 * @see {@link Auth0FastifyCommonOptions} for the options shared by both forms.
 *
 * @category Configuration
 */
export type Auth0FastifyOptions<
  RawServer extends RawServerBase = RawServerDefault,
  RawRequest extends RawRequestDefaultExpression<RawServer> = RawRequestDefaultExpression<RawServer>,
  RawReply extends RawReplyDefaultExpression<RawServer> = RawReplyDefaultExpression<RawServer>
> =
  | (Auth0FastifyCommonOptions<RawServer, RawRequest, RawReply> & {
      /**
       * The Auth0 domain, for example `example.us.auth0.com`.
       */
      domain: string;
      /**
       * The base URL of the application used for redirects and callbacks.
       * Required when using a static domain.
       */
      appBaseUrl: string;
    })
  | (Auth0FastifyCommonOptions<RawServer, RawRequest, RawReply> & {
      /**
       * A function that returns the Auth0 domain to use for each request.
       */
      domain: DomainResolver<StoreOptions<RawServer, RawRequest, RawReply>>;
      /**
       * Optional base URL used for redirects and callbacks.
       * When omitted, the base URL is inferred from the request host/proto.
       */
      appBaseUrl?: string;
    });

/**
 * The Auth0 plugin for Fastify. Register it to add Auth0 login, logout and session handling to your app.
 *
 * Registering the plugin mounts the `/auth/login`, `/auth/callback`, `/auth/logout` and `/auth/backchannel-logout`
 * routes (set `mountRoutes: false` to skip them, or `mountConnectRoutes: true` to also mount the account linking
 * routes) and decorates the Fastify instance with `auth0Client`, the underlying `ServerClient`. Use it to read the
 * user and access tokens in your own routes.
 *
 * @param fastify - The Fastify instance the plugin is registered on. Fastify passes it in.
 * @param options - The plugin options. See {@link Auth0FastifyOptions}.
 * @returns The Fastify plugin to pass to `fastify.register`.
 *
 * @example
 * ```ts
 * import Fastify from 'fastify';
 * import fastifyAuth0 from '@auth0/auth0-fastify';
 *
 * const fastify = Fastify();
 *
 * await fastify.register(fastifyAuth0, {
 *   domain: '<AUTH0_DOMAIN>',
 *   clientId: '<AUTH0_CLIENT_ID>',
 *   clientSecret: '<AUTH0_CLIENT_SECRET>',
 *   appBaseUrl: 'http://localhost:3000',
 *   sessionSecret: '<SESSION_SECRET>',
 * });
 *
 * fastify.get('/profile', async (request, reply) => {
 *   const user = await fastify.auth0Client!.getUser({ request, reply });
 *   return user;
 * });
 * ```
 *
 * @category Getting Started
 */
export default fp(async function auth0Fastify<
  RawServer extends RawServerBase = RawServerDefault,
  RawRequest extends RawRequestDefaultExpression<RawServer> = RawRequestDefaultExpression<RawServer>,
  RawReply extends RawReplyDefaultExpression<RawServer> = RawReplyDefaultExpression<RawServer>
>(
  fastify: FastifyInstance<RawServer, RawRequest, RawReply>,
  options: Auth0FastifyOptions<RawServer, RawRequest, RawReply>
) {
  const callbackPath = options.routes?.callback ?? '/auth/callback';
  const staticAppBaseUrl = options.appBaseUrl ? assertAppBaseUrl(options.appBaseUrl) : undefined;
  if (typeof options.domain === 'string' && !staticAppBaseUrl) {
    throw new Error('appBaseUrl is required when domain is a string.');
  }
  const staticRedirectUri = staticAppBaseUrl ? createRouteUrl(callbackPath, staticAppBaseUrl) : undefined;

  const resolveAppBaseUrl = (request: FastifyRequest<RouteGenericInterface, RawServer, RawRequest>): string => {
    if (staticAppBaseUrl) {
      return staticAppBaseUrl;
    }
    return inferAppBaseUrlFromRequest(request);
  };

  const auth0Client = new ServerClient<StoreOptions<RawServer, RawRequest, RawReply>>({
    domain: options.domain,
    clientId: options.clientId,
    clientSecret: options.clientSecret,
    clientAssertionSigningKey: options.clientAssertionSigningKey,
    clientAssertionSigningAlg: options.clientAssertionSigningAlg,
    authorizationParams: {
      audience: options.audience,
      ...(staticRedirectUri ? { redirect_uri: staticRedirectUri.toString() } : {}),
    },
    discoveryCache: options.discoveryCache,
    transactionStore: new CookieTransactionStore(
      { secret: options.sessionSecret },
      new FastifyCookieHandler<RawServer, RawRequest, RawReply>()
    ),
    stateStore: options.sessionStore
      ? new StatefulStateStore(
          {
            ...options.sessionConfiguration,
            secret: options.sessionSecret,
            store: options.sessionStore,
          },
          new FastifyCookieHandler<RawServer, RawRequest, RawReply>()
        )
      : new StatelessStateStore(
          {
            ...options.sessionConfiguration,
            secret: options.sessionSecret,
          },
          new FastifyCookieHandler<RawServer, RawRequest, RawReply>()
        ),
    stateIdentifier: options.sessionConfiguration?.cookie?.name,
    customFetch: options.customFetch,
  });

  if (!fastify.hasReplyDecorator('cookie')) {
    fastify.register(import('@fastify/cookie'));
  }

  const shouldMountRoutes = options.mountRoutes ?? true;

  if (shouldMountRoutes) {
    fastify.get(
      options.routes?.login ?? '/auth/login',
      async (
        request: FastifyRequest<
          {
            Querystring: {
              returnTo?: string;
              // Declared as `string | string[]` because Fastify's query parser turns a repeated
              // key into an array. `getQueryValue` narrows both shapes to a single value.
              session_transfer_token?: string | string[];
              organization?: string | string[];
            };
          },
          RawServer,
          RawRequest
        >,
        reply
      ) => {
        const appBaseUrl = resolveAppBaseUrl(request);
        const dangerousReturnTo = request.query.returnTo;
        const sanitizedReturnTo = toSafeRedirect(dangerousReturnTo || '/', appBaseUrl);
        const redirectUri = createRouteUrl(callbackPath, appBaseUrl);

        // Session Transfer Token redemption (impersonation via session transfer). When an
        // initiator app redirects here carrying `session_transfer_token`, forward it to
        // `/authorize` so Auth0 can redeem it and establish the impersonation session. The STT
        // is opaque and single-use: it is only passed through, never decoded or persisted.
        //
        // `organization` is forwarded only alongside an STT, which is exactly the pair that
        // `buildSessionTransferRedirect` emits. Scoping it that way keeps plain `/auth/login`
        // behaviour unchanged. It is passed as the first-class option, which is the form the
        // core prefers and which wins over `authorizationParams.organization`; a blank value
        // is rejected up front rather than sent as an empty `organization=`.
        const sessionTransferToken = getQueryValue(request.query.session_transfer_token);
        const organization = sessionTransferToken ? getQueryValue(request.query.organization) : undefined;

        const authorizationUrl = await auth0Client.startInteractiveLogin(
          {
            pushedAuthorizationRequests: options.pushedAuthorizationRequests,
            appState: { returnTo: sanitizedReturnTo },
            authorizationParams: {
              redirect_uri: redirectUri.toString(),
              ...(sessionTransferToken ? { session_transfer_token: sessionTransferToken } : {}),
            },
            ...(organization ? { organization } : {}),
          },
          { request, reply }
        );

        reply.redirect(authorizationUrl.href);
      }
    );

    fastify.get(options.routes?.callback ?? '/auth/callback', async (request, reply) => {
      const appBaseUrl = resolveAppBaseUrl(request);
      const { appState } = await auth0Client.completeInteractiveLogin<{ returnTo: string } | undefined>(
        createRouteUrl(request.url, appBaseUrl),
        { request, reply }
      );

      reply.redirect(appState?.returnTo ?? appBaseUrl);
    });

    fastify.get(options.routes?.logout ?? '/auth/logout', async (request, reply) => {
      const appBaseUrl = resolveAppBaseUrl(request);
      const logoutUrl = await auth0Client.logout({ returnTo: appBaseUrl.toString() }, { request, reply });

      reply.redirect(logoutUrl.href);
    });

    fastify.post(
      options.routes?.backchannelLogout ?? '/auth/backchannel-logout',
      async (
        request: FastifyRequest<
          {
            Body: { logout_token?: string };
          },
          RawServer,
          RawRequest
        >,
        reply
      ) => {
        const logoutToken = request.body.logout_token;

        if (!logoutToken) {
          reply.code(400).send('Missing `logout_token` in the request body.');

          return;
        }

        try {
          await auth0Client.handleBackchannelLogout(logoutToken, { request, reply });
          reply.code(204).send(null);
        } catch (e) {
          reply.code(400).send((e as Error).message);
        }
      }
    );

    const shouldMountConnectRoutes = options.mountConnectRoutes ?? false;

    if (shouldMountConnectRoutes) {
      fastify.get(
        options.routes?.connect ?? '/auth/connect',
        async (
          request: FastifyRequest<
            {
              Querystring: { connection: string; connectionScope: string; returnTo?: string };
            },
            RawServer,
            RawRequest
          >,
          reply
        ) => {
          const { connection, connectionScope, returnTo } = request.query;
          const dangerousReturnTo = returnTo;

          if (!connection) {
            return reply.code(400).send({
              error: 'invalid_request',
              error_description: 'connection is required',
            });
          }

          const appBaseUrl = resolveAppBaseUrl(request);
          const sanitizedReturnTo = toSafeRedirect(dangerousReturnTo || '/', appBaseUrl);
          const callbackPath = options.routes?.connectCallback ?? '/auth/connect/callback';
          const redirectUri = createRouteUrl(callbackPath, appBaseUrl);
          const linkUserUrl = await fastify.auth0Client!.startLinkUser(
            {
              connection: connection,
              connectionScope: connectionScope,
              authorizationParams: {
                redirect_uri: redirectUri.toString(),
              },
              appState: {
                returnTo: sanitizedReturnTo,
              },
            },
            { request, reply }
          );

          reply.redirect(linkUserUrl.href);
        }
      );

      fastify.get(options.routes?.connectCallback ?? '/auth/connect/callback', async (request, reply) => {
        const appBaseUrl = resolveAppBaseUrl(request);
        const { appState } = await fastify.auth0Client!.completeLinkUser<{ returnTo: string }>(
          createRouteUrl(request.url, appBaseUrl),
          {
            request,
            reply,
          }
        );

        reply.redirect(appState?.returnTo ?? appBaseUrl);
      });

      fastify.get(
        options.routes?.unconnect ?? '/auth/unconnect',
        async (
          request: FastifyRequest<
            {
              Querystring: { connection: string; returnTo?: string };
            },
            RawServer,
            RawRequest
          >,
          reply
        ) => {
          const { connection, returnTo } = request.query;
          const dangerousReturnTo = returnTo;

          if (!connection) {
            return reply.code(400).send({
              error: 'invalid_request',
              error_description: 'connection is required',
            });
          }

          const appBaseUrl = resolveAppBaseUrl(request);
          const sanitizedReturnTo = toSafeRedirect(dangerousReturnTo || '/', appBaseUrl);
          const callbackPath = options.routes?.unconnectCallback ?? '/auth/unconnect/callback';
          const redirectUri = createRouteUrl(callbackPath, appBaseUrl);
          const linkUserUrl = await fastify.auth0Client!.startUnlinkUser(
            {
              connection: connection,
              authorizationParams: {
                redirect_uri: redirectUri.toString(),
              },
              appState: {
                returnTo: sanitizedReturnTo,
              },
            },
            { request, reply }
          );

          reply.redirect(linkUserUrl.href);
        }
      );

      fastify.get(options.routes?.unconnectCallback ?? '/auth/unconnect/callback', async (request, reply) => {
        const appBaseUrl = resolveAppBaseUrl(request);
        const { appState } = await fastify.auth0Client!.completeUnlinkUser<{ returnTo: string }>(
          createRouteUrl(request.url, appBaseUrl),
          {
            request,
            reply,
          }
        );

        reply.redirect(appState?.returnTo ?? appBaseUrl);
      });
    }
  }

  fastify.decorate('auth0Client', auth0Client);
});
