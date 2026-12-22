/**
 * Thrown when the SDK's cookie handler is asked to read or write a cookie without the store options, which carry
 * the Fastify request and reply it needs to do so.
 *
 * The plugin passes the store options on every call it makes. You only see this error if you call a cookie
 * operation yourself without them.
 *
 * @category Errors
 */
export class MissingStoreOptionsError extends Error {
  /**
   * The error code, always `missing_store_options_error`.
   */
  public code: string = 'missing_store_options_error';

  /**
   * @param message - An optional message that replaces the default one.
   */
  constructor(message?: string) {
    super(message ?? 'The store options are missing, making it impossible to interact with the store.');
    this.name = 'MissingStoreOptionsError';
  }
}
