/**
 * Ed25519 key management utilities.
 * Handles key loading, JWK conversion, and JWK thumbprint computation.
 */

import { createPrivateKey, createPublicKey, type KeyObject } from "node:crypto";
import { createHash } from "node:crypto";
import { exportJWK, importPKCS8 } from "jose";

/**
 * Load an Ed25519 private key from PEM string or CryptoKey.
 */
export async function loadPrivateKey(
  key: CryptoKey | string,
): Promise<KeyObject> {
  if (typeof key === "string") {
    // PEM format
    return createPrivateKey({
      key,
      format: "pem",
      type: "pkcs8",
    });
  }
  // Already a CryptoKey — this shouldn't happen in Node, but handle gracefully
  throw new Error(
    "CryptoKey is not supported in Node.js. Please provide a PEM string.",
  );
}

/**
 * Derive the public key from a private key.
 */
export function derivePublicKey(privateKey: KeyObject): KeyObject {
  return createPublicKey(privateKey);
}

/**
 * Export a KeyObject to JWK format.
 */
export async function exportPublicKeyJwk(
  privateKey: KeyObject,
): Promise<JsonWebKey> {
  const publicKey = derivePublicKey(privateKey);
  const jwk = publicKey.export({ format: "jwk" });
  return jwk as JsonWebKey;
}

/**
 * Compute the JWK Thumbprint (RFC 7638) for an Ed25519 public key.
 * Used as the `keyid` in HTTP Message Signatures.
 *
 * For OKP (Ed25519) keys, the thumbprint input is:
 *   {"crv":"Ed25519","kty":"OKP","x":"<base64url>"}
 *
 * @see https://www.rfc-editor.org/rfc/rfc7638.html
 */
export function computeJwkThumbprint(jwk: JsonWebKey): string {
  // Per RFC 7638 §3.2: lexicographic ordering of required members
  // For OKP: crv, kty, x
  const thumbprintInput = JSON.stringify({
    crv: jwk.crv,
    kty: jwk.kty,
    x: (jwk as Record<string, unknown>).x,
  });

  const hash = createHash("sha-256")
    .update(thumbprintInput, "utf-8")
    .digest();

  // Base64url encode
  return hash
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

/**
 * Create a complete GnapClientKey from a KeyObject.
 */
export async function createGnapClientKey(privateKey: KeyObject) {
  const jwk = await exportPublicKeyJwk(privateKey);
  const keyId = computeJwkThumbprint(jwk);

  return {
    jwk,
    keyId,
    privateKey,
  };
}
