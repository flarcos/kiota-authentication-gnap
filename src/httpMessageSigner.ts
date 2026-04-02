/**
 * RFC 9421 HTTP Message Signatures for GNAP.
 * @see https://www.rfc-editor.org/rfc/rfc9421.html
 * @see https://www.rfc-editor.org/rfc/rfc9635.html#section-7.3.1
 *
 * Uses the `http-message-signatures` package (same as the official
 * @interledger/http-signature-utils) for signature base construction
 * and Ed25519 signing.
 *
 * Open Payments requires Ed25519-based signatures covering:
 * - @method, @target-uri (always)
 * - authorization (when token attached)
 * - content-digest, content-length, content-type (when body present)
 */

import { type KeyObject } from "node:crypto";
import { createSigner, httpbis } from "http-message-signatures";
import { GnapSignatureError } from "./errors.js";

export interface SignatureParams {
  /** The signing key */
  privateKey: KeyObject;
  /** The key ID (from wallet JWKS) */
  keyId: string;
  /** HTTP method (GET, POST, etc.) */
  method: string;
  /** Full target URI */
  targetUri: string;
  /** Request headers (key-value pairs) */
  headers: Map<string, string>;
  /** Whether the request has a body */
  hasBody: boolean;
}

/**
 * Signs an HTTP request per RFC 9421 and returns the Signature and
 * Signature-Input header values.
 *
 * Uses the same signing library as the official @interledger/http-signature-utils
 * to ensure full compatibility with the Open Payments authorization server.
 */
export async function createHttpSignature(params: SignatureParams): Promise<{
  signature: string;
  signatureInput: string;
}> {
  const { privateKey, keyId, method, targetUri, headers, hasBody } = params;

  // Build the list of covered components — order matters
  // Matches @interledger/http-signature-utils exactly
  const components: string[] = ["@method", "@target-uri"];

  // Always include authorization if present
  if (headers.has("authorization")) {
    components.push("authorization");
  }

  // Include body-related components when a body is present
  // Order: content-digest, content-length, content-type
  if (hasBody) {
    if (headers.has("content-digest")) {
      components.push("content-digest");
    }
    if (headers.has("content-length")) {
      components.push("content-length");
    }
    if (headers.has("content-type")) {
      components.push("content-type");
    }
  }

  try {
    // Create the signer using the same API as the official OP implementation
    const signingKey = createSigner(privateKey, "ed25519", keyId);

    // Convert our Map to a plain object for the http-message-signatures lib
    const headersObj: Record<string, string> = {};
    for (const [key, value] of headers) {
      headersObj[key] = value;
    }

    // Sign using httpbis (RFC 9421) mode
    const { headers: signedHeaders } = await httpbis.signMessage(
      {
        key: signingKey,
        name: "sig1",
        params: ["keyid", "created"],
        fields: components,
      },
      {
        method,
        url: targetUri,
        headers: headersObj,
      },
    );

    return {
      signature: signedHeaders["Signature"] as string,
      signatureInput: signedHeaders["Signature-Input"] as string,
    };
  } catch (error) {
    throw new GnapSignatureError(
      `Failed to sign request: ${error instanceof Error ? error.message : String(error)}`,
    );
  }
}
