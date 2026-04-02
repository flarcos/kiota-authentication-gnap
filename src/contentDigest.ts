/**
 * RFC 9530 Content-Digest computation.
 * @see https://www.rfc-editor.org/rfc/rfc9530.html
 */

import { createHash } from "node:crypto";

/**
 * Compute the Content-Digest header value for an HTTP request body.
 * Uses SHA-256 as required by Open Payments.
 *
 * @param body - The request body as a Buffer or Uint8Array
 * @returns The Content-Digest header value (e.g. "sha-256=:base64value:")
 */
export function computeContentDigest(body: Uint8Array): string {
  const hash = createHash("sha-256").update(body).digest("base64");
  return `sha-256=:${hash}:`;
}

/**
 * Compute Content-Digest from a string body (UTF-8 encoded).
 */
export function computeContentDigestFromString(body: string): string {
  return computeContentDigest(Buffer.from(body, "utf-8"));
}
