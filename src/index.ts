/**
 * @flarcos/kiota-authentication-gnap
 *
 * GNAP (RFC 9635) Authentication Provider for Microsoft Kiota.
 * Enables Kiota-generated API clients to authenticate using the
 * Grant Negotiation and Authorization Protocol with HTTP Message
 * Signatures (RFC 9421).
 *
 * @packageDocumentation
 */

// Main provider
export { GnapAuthenticationProvider } from "./gnapAuthenticationProvider.js";

// Access token lifecycle
export { GnapAccessTokenProvider } from "./gnapAccessTokenProvider.js";

// Token storage
export { InMemoryGnapTokenStore } from "./gnapTokenStore.js";

// HTTP Message Signatures (RFC 9421)
export { createHttpSignature } from "./httpMessageSigner.js";
export type { SignatureParams } from "./httpMessageSigner.js";

// Content-Digest (RFC 9530)
export {
  computeContentDigest,
  computeContentDigestFromString,
} from "./contentDigest.js";

// Key management
export {
  loadPrivateKey,
  derivePublicKey,
  exportPublicKeyJwk,
  computeJwkThumbprint,
  createGnapClientKey,
} from "./keyManagement.js";

// Errors
export {
  GnapError,
  GnapGrantError,
  GnapInteractionRequiredError,
  GnapTokenExpiredError,
  GnapSignatureError,
} from "./errors.js";

// Types
export type {
  GnapClientKey,
  GnapClientInstance,
  GnapAccessRight,
  GnapGrantRequest,
  GnapAccessToken,
  GnapGrantResponse,
  StoredGnapToken,
  InteractionResult,
  GnapAuthenticationProviderOptions,
  InteractionHandler,
  GnapTokenStore,
} from "./types.js";
