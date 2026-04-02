/**
 * GNAP Authentication Provider for Kiota.
 *
 * Implements the Kiota AuthenticationProvider interface to authenticate
 * requests using the GNAP protocol (RFC 9635) with HTTP Message Signatures
 * (RFC 9421).
 *
 * This is the main entry point for the package. Usage:
 *
 * ```typescript
 * import { GnapAuthenticationProvider } from "@flarcos/kiota-authentication-gnap";
 *
 * const authProvider = new GnapAuthenticationProvider({
 *   authServerUrl: "https://auth.wallet.example/.well-known/...",
 *   privateKey: fs.readFileSync("private-key.pem", "utf-8"),
 *   clientIdentifier: "https://wallet.example/alice",
 *   accessRights: [{ type: "outgoing-payment", actions: ["create", "read"] }],
 * });
 *
 * const adapter = new FetchRequestAdapter(authProvider);
 * const client = new OpenPaymentsClient(adapter);
 * ```
 */

import type { AuthenticationProvider } from "@microsoft/kiota-abstractions";
import type { RequestInformation } from "@microsoft/kiota-abstractions";
import type { KeyObject } from "node:crypto";

import {
  GnapAccessTokenProvider,
  type GrantRequestParams,
} from "./gnapAccessTokenProvider.js";
import { InMemoryGnapTokenStore } from "./gnapTokenStore.js";
import { createHttpSignature } from "./httpMessageSigner.js";
import { computeContentDigest } from "./contentDigest.js";
import { loadPrivateKey, createGnapClientKey } from "./keyManagement.js";
import {
  GnapInteractionRequiredError,
  GnapError,
} from "./errors.js";
import type {
  GnapAuthenticationProviderOptions,
  GnapTokenStore,
  StoredGnapToken,
  InteractionHandler,
  GnapAccessToken,
} from "./types.js";

export class GnapAuthenticationProvider implements AuthenticationProvider {
  private readonly authServerUrl: string;
  private readonly clientIdentifier: string;
  private readonly accessRights: GnapAuthenticationProviderOptions["accessRights"];
  private readonly interact: GnapAuthenticationProviderOptions["interact"];
  private readonly interactionHandler?: InteractionHandler;
  private readonly tokenStore: GnapTokenStore;
  private readonly allowedHosts: Set<string>;
  private readonly tokenProvider: GnapAccessTokenProvider;

  // Initialized lazily on first use
  private keyPromise: Promise<{
    privateKey: KeyObject;
    jwk: JsonWebKey;
    keyId: string;
  }> | null = null;
  private readonly rawKey: CryptoKey | string;

  constructor(options: GnapAuthenticationProviderOptions) {
    this.authServerUrl = options.authServerUrl;
    this.clientIdentifier = options.clientIdentifier;
    this.accessRights = options.accessRights;
    this.interact = options.interact;
    this.interactionHandler = options.interactionHandler;
    this.tokenStore = options.tokenStore ?? new InMemoryGnapTokenStore();
    this.allowedHosts = new Set(options.allowedHosts ?? []);
    this.tokenProvider = new GnapAccessTokenProvider();
    this.rawKey = options.privateKey;
  }

  /**
   * Lazily initialize the key material.
   */
  private async getKeyMaterial() {
    if (!this.keyPromise) {
      this.keyPromise = (async () => {
        const privateKey = await loadPrivateKey(this.rawKey);
        const { jwk, keyId } = await createGnapClientKey(privateKey);
        return { privateKey, jwk, keyId };
      })();
    }
    return this.keyPromise;
  }

  /**
   * Authenticate a Kiota request by:
   * 1. Obtaining/caching a GNAP access token
   * 2. Setting the Authorization: GNAP header
   * 3. Computing Content-Digest for request bodies
   * 4. Signing the request with HTTP Message Signatures
   */
  authenticateRequest = async (
    request: RequestInformation,
    additionalAuthenticationContext?: Record<string, unknown>,
  ): Promise<void> => {
    if (!request) {
      throw new GnapError("Request information cannot be null");
    }

    // Check allowed hosts
    if (this.allowedHosts.size > 0) {
      const url = new URL(request.URL);
      if (!this.allowedHosts.has(url.host)) {
        return; // Skip auth for non-allowed hosts
      }
    }

    const { privateKey, jwk, keyId } = await this.getKeyMaterial();

    // Step 1: Get or obtain an access token
    const token = await this.getAccessToken(privateKey, jwk, keyId);

    // Step 2: Set Authorization header
    request.headers.add("Authorization", `GNAP ${token.value}`);

    // Step 3: Compute Content-Digest if body is present
    const method = request.httpMethod?.toString() ?? "GET";
    const bodyContent = request.content;
    let hasBody = false;

    if (bodyContent && bodyContent.byteLength > 0) {
      hasBody = true;
      const digest = computeContentDigest(new Uint8Array(bodyContent));
      request.headers.add("Content-Digest", digest);
    }

    // Step 4: Sign the request
    const headersMap = new Map<string, string>();

    // Extract existing headers from RequestInformation
    const headersIterator = request.headers.entries();
    let headerEntry = headersIterator.next();
    while (!headerEntry.done) {
      const [key, values] = headerEntry.value;
      if (values.size > 0) {
        // Use the first value
        headersMap.set(key.toLowerCase(), values.values().next().value as string);
      }
      headerEntry = headersIterator.next();
    }

    const { signature, signatureInput } = await createHttpSignature({
      privateKey,
      keyId,
      method,
      targetUri: request.URL,
      headers: headersMap,
      hasBody,
    });

    request.headers.add("Signature", signature);
    request.headers.add("Signature-Input", signatureInput);
  };

  /**
   * Get an access token — either from cache or by negotiating a new grant.
   */
  private async getAccessToken(
    privateKey: KeyObject,
    jwk: JsonWebKey,
    keyId: string,
  ): Promise<GnapAccessToken> {
    // Try cache first
    const cached = await this.tokenStore.get(this.authServerUrl);
    if (cached) {
      return cached.token;
    }

    // Request new grant
    try {
      const token = await this.tokenProvider.requestGrant({
        authServerUrl: this.authServerUrl,
        clientIdentifier: this.clientIdentifier,
        clientKeyJwk: jwk,
        privateKey,
        keyId,
        accessRights: this.accessRights,
        interact: this.interact,
      });

      // Cache the token
      await this.tokenStore.set(this.authServerUrl, {
        token,
        acquiredAt: Date.now(),
        authServerUrl: this.authServerUrl,
      });

      return token;
    } catch (error) {
      if (error instanceof GnapInteractionRequiredError) {
        return this.handleInteraction(error, privateKey, keyId);
      }
      throw error;
    }
  }

  /**
   * Handle interactive grants (redirect-based user consent).
   */
  private async handleInteraction(
    error: GnapInteractionRequiredError,
    privateKey: KeyObject,
    keyId: string,
  ): Promise<GnapAccessToken> {
    if (!this.interactionHandler) {
      throw new GnapError(
        "Grant requires user interaction but no InteractionHandler is configured. " +
          `Redirect URL: ${error.redirectUrl}`,
      );
    }

    // Delegate to the interaction handler
    const result = await this.interactionHandler.handleRedirect(
      error.redirectUrl,
      error.finishNonce ?? "",
    );

    // Continue the grant with the interact_ref
    const token = await this.tokenProvider.continueGrant(
      error.continueUri,
      error.continueAccessToken,
      result.interactRef,
      privateKey,
      keyId,
    );

    // Cache the token
    await this.tokenStore.set(this.authServerUrl, {
      token,
      acquiredAt: Date.now(),
      authServerUrl: this.authServerUrl,
      continueUri: error.continueUri,
      continueAccessToken: error.continueAccessToken,
    });

    return token;
  }

  /**
   * Rotate the current access token.
   */
  async rotateToken(): Promise<GnapAccessToken> {
    const { privateKey, keyId } = await this.getKeyMaterial();
    const cached = await this.tokenStore.get(this.authServerUrl);

    if (!cached) {
      throw new GnapError("No cached token to rotate");
    }

    if (!cached.token.manage) {
      throw new GnapError("Token does not have a management URL");
    }

    const newToken = await this.tokenProvider.rotateToken(
      cached.token.manage,
      cached.token.value,
      privateKey,
      keyId,
    );

    await this.tokenStore.set(this.authServerUrl, {
      token: newToken,
      acquiredAt: Date.now(),
      authServerUrl: this.authServerUrl,
      continueUri: cached.continueUri,
      continueAccessToken: cached.continueAccessToken,
    });

    return newToken;
  }

  /**
   * Revoke the current access token.
   */
  async revokeToken(): Promise<void> {
    const { privateKey, keyId } = await this.getKeyMaterial();
    const cached = await this.tokenStore.get(this.authServerUrl);

    if (!cached) {
      return; // Nothing to revoke
    }

    if (cached.token.manage) {
      await this.tokenProvider.revokeToken(
        cached.token.manage,
        cached.token.value,
        privateKey,
        keyId,
      );
    }

    await this.tokenStore.delete(this.authServerUrl);
  }
}
