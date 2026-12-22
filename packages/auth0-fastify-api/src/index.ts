import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import fp from 'fastify-plugin';

import {
  ApiClient,
  type ApiClientOptions,
  type DPoPOptions,
  type DiscoveryCacheOptions,
  type DomainsResolver,
  type VerifyAccessTokenOptions,
  AuthError,
} from '@auth0/auth0-api-js';

/**
 * The options for `fastify.requireAuth()`.
 *
 * @category Token Verification
 */
export type AuthRouteOptions = {
  /**
   * The scope or scopes the access token must contain. The request is rejected with a 403 response if any of them
   * is missing.
   */
  scopes?: string | string[];
};

declare module 'fastify' {
  interface FastifyInstance {
    requireAuth: (opts?: AuthRouteOptions) => (request: FastifyRequest, reply: FastifyReply) => Promise<void>;
    auth0Client: ApiClient | undefined;
  }

  interface FastifyRequest {
    user: Token;

    getToken(): string | undefined;
  }
}

/**
 * The options that every configuration of the plugin accepts. {@link Auth0FastifyApiOptions} adds the `domain` and
 * `domains` rules on top.
 *
 * @category Configuration
 */
export type Auth0FastifyApiCommonOptions = {
  /**
   * The audience for the API
   */
  audience: string;
  /**
   * Optional list of allowed JWT algorithms for access token verification.
   * Defaults to ['RS256'] when not provided. HS* values are rejected.
   */
  algorithms?: string[];
  /**
   * The optional client ID of the application.
   * Required when using the `getAccessTokenForConnection`, `getTokenByExchangeProfile`,
   * or `getTokenOnBehalfOf` methods.
   */
  clientId?: string;
  /**
   * The optional client secret of the application.
   * At least one of `clientSecret` or `clientAssertionSigningKey` is required when using the
   * `getAccessTokenForConnection`, `getTokenByExchangeProfile`, or `getTokenOnBehalfOf` methods.
   */
  clientSecret?: string;
  /**
   * The optional client assertion signing key to use.
   * At least one of `clientSecret` or `clientAssertionSigningKey` is required when using the
   * `getAccessTokenForConnection`, `getTokenByExchangeProfile`, or `getTokenOnBehalfOf` methods.
   */
  clientAssertionSigningKey?: string | CryptoKey;
  /**
   * The optional client assertion signing algorithm to use with the `clientAssertionSigningKey`.
   * If not provided, it will default to `RS256`.
   */
  clientAssertionSigningAlg?: string;
  /**
   * Optional, custom Fetch implementation to use.
   */
  customFetch?: typeof fetch;
  /**
   * Optional discovery cache configuration for OIDC metadata and JWKS fetchers.
   * TTL is in seconds. Defaults to the ApiClient defaults when omitted.
   */
  discoveryCache?: DiscoveryCacheOptions;
  /**
   * Optional DPoP (Demonstration of Proof-of-Possession) configuration.
   *
   * - `mode: 'allowed'` (default): accepts both Bearer and DPoP-bound tokens.
   * - `mode: 'required'`: only DPoP-bound tokens are accepted.
   * - `mode: 'disabled'`: DPoP is ignored; Bearer-only behavior.
   */
  dpop?: DPoPOptions;
};

/**
 * The options for the Auth0 Fastify API plugin.
 *
 * Provide the Auth0 `domain`, or provide `domains` as an allowlist or resolver to accept tokens from more than one
 * domain. The client credentials (`clientId` with `clientSecret` or `clientAssertionSigningKey`) are only needed
 * for the token exchange methods on `fastify.auth0Client`, and only together with `domain`.
 *
 * @see {@link Auth0FastifyApiCommonOptions} for the options shared by both forms.
 *
 * @category Configuration
 */
export type Auth0FastifyApiOptions =
  | (Auth0FastifyApiCommonOptions & {
      /**
       * The auth0 domain (without https://)
       */
      domain: string;
      /**
       * Optional domain allowlist or resolver for access token verification.
       * When provided, token verification uses this instead of `domain`.
       * Provide domains as shown in the Auth0 Dashboard (for example, "example.auth0.com").
       * The underlying ApiClient also normalizes equivalent `https://` values without path, query, or fragment.
       */
      domains?: string[] | DomainsResolver;
    })
  | (Auth0FastifyApiCommonOptions & {
      /**
       * Domain allowlist or resolver for access token verification.
       * Provide domains as shown in the Auth0 Dashboard (for example, "example.auth0.com").
       * The underlying ApiClient also normalizes equivalent `https://` values without path, query, or fragment.
       */
      domains: string[] | DomainsResolver;
      domain?: never;
      clientId?: never;
      clientSecret?: never;
      clientAssertionSigningKey?: never;
      clientAssertionSigningAlg?: never;
    });

/**
 * The verified claims of the access token on the request, available as `request.user` in routes protected with
 * `fastify.requireAuth()`.
 *
 * It also carries any other claim in the token.
 *
 * @category Token Verification
 */
export interface Token {
  /**
   * The subject of the token, which is the ID of the user or application it was issued to.
   */
  sub: string;
  /**
   * The audience of the token, which is the API identifier or a list of them.
   */
  aud: string | string[];
  /**
   * The issuer of the token, which is the Auth0 domain URL.
   */
  iss: string;
  /**
   * The space-separated scopes granted to the token.
   */
  scope?: string;
}

function validateScopes(token: Token, requiredScopes: string | string[]): boolean {
  const scopes = Array.isArray(requiredScopes) ? requiredScopes : [requiredScopes];

  // Extract token scopes (handling different formats)
  let tokenScopes: string[] = [];

  if (token.scope) {
    tokenScopes = typeof token.scope === 'string' ? token.scope.split(' ') : token.scope;
  }

  // All required scopes must be present
  return scopes.every((required) => tokenScopes.includes(required));
}

function hasDomain(options: Auth0FastifyApiOptions): options is Extract<Auth0FastifyApiOptions, { domain: string }> {
  return typeof (options as { domain?: unknown }).domain === 'string';
}

type ApiClientBaseOptions = {
  audience: ApiClientOptions['audience'];
  algorithms?: ApiClientOptions['algorithms'];
  customFetch?: ApiClientOptions['customFetch'];
  discoveryCache?: ApiClientOptions['discoveryCache'];
  dpop?: ApiClientOptions['dpop'];
};

async function auth0FastifyApi(fastify: FastifyInstance, options: Auth0FastifyApiOptions) {
  if (!options.audience) {
    throw new Error('In order to use the Auth0 Api plugin, you must provide an audience.');
  }

  const baseClientOptions: ApiClientBaseOptions = {
    audience: options.audience,
    algorithms: options.algorithms,
    customFetch: options.customFetch,
    discoveryCache: options.discoveryCache,
    dpop: options.dpop,
  };

  const clientOptions: ApiClientOptions = hasDomain(options)
    ? {
        ...baseClientOptions,
        domain: options.domain,
        domains: options.domains,
        clientId: options.clientId,
        clientSecret: options.clientSecret,
        clientAssertionSigningKey: options.clientAssertionSigningKey,
        clientAssertionSigningAlg: options.clientAssertionSigningAlg,
      }
    : {
        ...baseClientOptions,
        domains: options.domains,
      };

  const apiClient = new ApiClient(clientOptions);

  const replyWithError = (
    reply: FastifyReply,
    statusCode: number,
    error: string,
    errorDescription: string,
    headers?: Record<string, string | string[]>
  ) => {
    if (headers) {
      for (const [key, value] of Object.entries(headers)) {
        if (Array.isArray(value)) {
          for (const v of value) {
            reply.header(key, v);
          }
        } else {
          reply.header(key, value);
        }
      }
    } else {
      reply.header(
        'WWW-Authenticate',
        `Bearer error="${error.replaceAll('"', '\\"')}", error_description="${errorDescription.replaceAll('"', '\\"')}"`
      );
    }

    return reply.code(statusCode).send({
      error: error,
      error_description: errorDescription,
    });
  };

  fastify.decorate('requireAuth', function (opts: AuthRouteOptions = {}) {
    return async function (request: FastifyRequest, reply: FastifyReply) {
      const { accessToken, scheme } = extractToken(request);

      if (!accessToken) {
        return replyWithError(reply, 400, 'invalid_request', 'No Authorization provided');
      }

      try {
        const httpUrl = buildRequestUrl(request);
        const dpopProof = extractDpopProof(request);

        if (dpopProof && !httpUrl) {
          return replyWithError(
            reply,
            400,
            'invalid_request',
            'Unable to construct request URL for DPoP validation. Ensure trustProxy is configured if behind a proxy.'
          );
        }

        const verifyOptions: VerifyAccessTokenOptions = dpopProof
          ? {
              accessToken,
              scheme,
              dpopProof,
              httpMethod: request.method,
              httpUrl: httpUrl!,
              headers: request.headers as Record<string, string | string[] | undefined>,
            }
          : options.domains
          ? {
              accessToken,
              scheme,
              httpUrl,
              headers: request.headers as Record<string, string | string[] | undefined>,
            }
          : {
              accessToken,
              scheme,
            };

        const token = (await apiClient.verifyAccessToken(verifyOptions)) as Token;

        if (opts.scopes && !validateScopes(token, opts.scopes)) {
          return replyWithError(reply, 403, 'insufficient_scope', 'Insufficient scopes');
        }

        request['user'] = token;
      } catch (error) {
        if (error instanceof AuthError) {
          const statusCode = error.statusCode ?? 401;
          const errorCode =
            error.code === 'verify_access_token_error'
              ? 'invalid_token'
              : error.code === 'invalid_dpop_proof'
              ? 'invalid_dpop_proof'
              : error.code === 'invalid_request'
              ? 'invalid_request'
              : 'invalid_token';
          return replyWithError(reply, statusCode, errorCode, error.message, error.headers);
        }

        return replyWithError(reply, 401, 'invalid_token', 'Invalid token');
      }
    };
  });

  fastify.decorateRequest('getToken', function () {
    return getToken(this);
  });

  fastify.decorate('auth0Client', apiClient);
}

/**
 * The Auth0 plugin for Fastify APIs. Register it to verify the Auth0 access token on incoming requests.
 *
 * Registering the plugin decorates the Fastify instance with `requireAuth()`, a preHandler factory that rejects
 * requests without a valid access token, and with `auth0Client`, the underlying `ApiClient`. Inside a protected
 * route, `request.user` holds the verified token claims (see {@link Token}) and `request.getToken()` returns the raw
 * access token.
 *
 * @param fastify - The Fastify instance the plugin is registered on. Fastify passes it in.
 * @param options - The plugin options. See {@link Auth0FastifyApiOptions}.
 * @returns The Fastify plugin to pass to `fastify.register`.
 *
 * @example
 * ```ts
 * import Fastify from 'fastify';
 * import fastifyAuth0Api from '@auth0/auth0-fastify-api';
 *
 * const fastify = Fastify();
 *
 * await fastify.register(fastifyAuth0Api, {
 *   domain: '<AUTH0_DOMAIN>',
 *   audience: '<AUTH0_AUDIENCE>',
 * });
 *
 * fastify.get(
 *   '/api/private',
 *   { preHandler: fastify.requireAuth({ scopes: 'read:messages' }) },
 *   async (request) => `Hello, ${request.user.sub}`
 * );
 * ```
 *
 * @category Getting Started
 */
export default fp(auth0FastifyApi);

function extractToken(request: FastifyRequest): { accessToken: string | undefined; scheme: string } {
  const parts = request.headers.authorization?.split(' ');

  if (parts?.length === 2) {
    const scheme = parts[0]!.toLowerCase();
    if (scheme === 'bearer' || scheme === 'dpop') {
      return { accessToken: parts[1], scheme };
    }
  }

  return { accessToken: undefined, scheme: 'bearer' };
}

function getToken(request: FastifyRequest): string | undefined {
  return extractToken(request).accessToken;
}

function extractDpopProof(request: FastifyRequest): string | undefined {
  const value = request.headers['dpop'];
  if (typeof value === 'string' && value.length > 0) {
    return value;
  }
  return undefined;
}

function buildRequestUrl(request: FastifyRequest): string | undefined {
  if (!request.host || !request.protocol) {
    return undefined;
  }

  return `${request.protocol}://${request.host}${request.url}`;
}

export type {
  DPoPOptions,
  DomainsResolver,
  DomainsResolverContext,
  OnBehalfOfTokenOptions,
  OnBehalfOfTokenResult,
} from '@auth0/auth0-api-js';
export {
  getCurrentActor,
  getDelegationChain,
  InvalidDpopProofError,
  InvalidRequestError,
  MissingClientAuthError,
  TokenExchangeError,
  VerifyAccessTokenError,
} from '@auth0/auth0-api-js';
