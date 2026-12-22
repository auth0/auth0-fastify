import { CookieHandler, CookieSerializeOptions } from '@auth0/auth0-server-js';
import type { RawServerBase, RawRequestDefaultExpression, RawReplyDefaultExpression, RawServerDefault } from 'fastify';
import { StoreOptions } from '../types.js';
import { MissingStoreOptionsError } from '../errors/index.js';

export class FastifyCookieHandler<
  RawServer extends RawServerBase = RawServerDefault,
  RawRequest extends RawRequestDefaultExpression<RawServer> = RawRequestDefaultExpression<RawServer>,
  RawReply extends RawReplyDefaultExpression<RawServer> = RawReplyDefaultExpression<RawServer>
> implements CookieHandler<StoreOptions<RawServer, RawRequest, RawReply>>
{
  setCookie(
    name: string,
    value: string,
    options?: CookieSerializeOptions,
    storeOptions?: StoreOptions<RawServer, RawRequest, RawReply>
  ): void {
    if (!storeOptions) {
      throw new MissingStoreOptionsError();
    }

    storeOptions.reply.setCookie(name, value, options || {});

    // The browser only sends this cookie with the next request, so make the write visible to later reads in this one.
    // Keep this after reply.setCookie: when @fastify/cookie is registered with `hook: false`, that call is what
    // creates request.cookies.
    // `maxAge: 0` is how a store asks to clear a cookie, and the browser drops it, so a later read must not find it.
    if (storeOptions.request.cookies) {
      if (options?.maxAge != null && options.maxAge <= 0) {
        delete storeOptions.request.cookies[name];
      } else {
        storeOptions.request.cookies[name] = value;
      }
    }
  }

  getCookie(name: string, storeOptions?: StoreOptions<RawServer, RawRequest, RawReply>): string | undefined {
    if (!storeOptions) {
      throw new MissingStoreOptionsError();
    }

    return storeOptions.request.cookies?.[name];
  }

  getCookies(storeOptions?: StoreOptions<RawServer, RawRequest, RawReply>): Record<string, string> {
    if (!storeOptions) {
      throw new MissingStoreOptionsError();
    }

    return storeOptions.request.cookies as Record<string, string>;
  }

  deleteCookie(name: string, storeOptions?: StoreOptions<RawServer, RawRequest, RawReply>): void {
    if (!storeOptions) {
      throw new MissingStoreOptionsError();
    }

    storeOptions.reply.clearCookie(name);

    // Mirror the clear on the request, so a later read in the same request does not find the old value.
    // Also after reply.clearCookie, for the same reason as in setCookie.
    if (storeOptions.request.cookies) {
      delete storeOptions.request.cookies[name];
    }
  }
}
