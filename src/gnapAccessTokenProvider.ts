/**
 * GNAP Access Token Provider.
 * Handles the full GNAP (RFC 9635) grant lifecycle:
 * - Grant request (§2)
 * - Grant continuation (§5)
 * - Token rotation (§6.1)
 * - Token revocation (§6.2)
 *
 * All requests to the Authorization Server are signed with RFC 9421.
 */

import type { KeyObject } from "node:crypto";
import { createHttpSignature } from "./httpMessageSigner.js";
import { computeContentDigestFromString } from "./contentDigest.js";
import { GnapGrantError, GnapInteractionRequiredError } from "./errors.js";
import type {
  GnapGrantRequest,
  GnapGrantResponse,
  GnapAccessToken,
  GnapAccessRight,
  GnapClientKey,
} from "./types.js";

export interface GrantRequestParams {
  /** Authorization Server grant endpoint URL */
  authServerUrl: string;
  /** Client identifier (wallet address URL) */
  clientIdentifier: string;
  /** Client public key in JWK format */
  clientKeyJwk: JsonWebKey;
  /** Client private key for signing */
  privateKey: KeyObject;
  /** JWK thumbprint key ID */
  keyId: string;
  /** Access rights to request */
  accessRights: GnapAccessRight[];
  /** Interaction configuration */
  interact?: GnapGrantRequest["interact"];
}

export class GnapAccessTokenProvider {
  /**
   * Request a new grant from the Authorization Server.
   * Returns the access token for non-interactive grants,
   * or throws GnapInteractionRequiredError if user consent is needed.
   */
  async requestGrant(params: GrantRequestParams): Promise<GnapAccessToken> {
    const {
      authServerUrl,
      clientIdentifier,
      clientKeyJwk,
      privateKey,
      keyId,
      accessRights,
      interact,
    } = params;

    // Build the GNAP grant request body (§2)
    // Open Payments uses a simplified client format:
    // - string: wallet address URL (backwards compatible)
    // - { walletAddress: "..." }: wallet address in object form
    // - { jwk: {...} }: directed identity (non-interactive only)
    const grantRequest: GnapGrantRequest = {
      access_token: {
        access: accessRights,
      },
      client: clientIdentifier,
    };

    if (interact) {
      grantRequest.interact = interact;
    }

    const body = JSON.stringify(grantRequest);

    // Compute Content-Digest
    const contentDigest = computeContentDigestFromString(body);

    // Build headers
    const headers = new Map<string, string>();
    headers.set("content-type", "application/json");
    headers.set("content-digest", contentDigest);
    headers.set("content-length", Buffer.byteLength(body).toString());

    // Sign the request (RFC 9421)
    const { signature, signatureInput } = await createHttpSignature({
      privateKey,
      keyId,
      method: "POST",
      targetUri: authServerUrl,
      headers,
      hasBody: true,
    });

    // Send the grant request
    const response = await fetch(authServerUrl, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Content-Digest": contentDigest,
        "Content-Length": Buffer.byteLength(body).toString(),
        Signature: signature,
        "Signature-Input": signatureInput,
      },
      body,
    });

    const grantResponse = (await response.json()) as GnapGrantResponse;

    // Handle error response
    if (grantResponse.error) {
      throw new GnapGrantError(
        grantResponse.error.code,
        grantResponse.error.description,
      );
    }

    // Non-interactive: access token returned directly
    if (grantResponse.access_token) {
      return grantResponse.access_token;
    }

    // Interactive: AS requires user consent
    if (grantResponse.interact?.redirect && grantResponse.continue) {
      throw new GnapInteractionRequiredError(
        grantResponse.interact.redirect,
        grantResponse.continue.uri,
        grantResponse.continue.access_token.value,
        grantResponse.interact.finish,
      );
    }

    throw new GnapGrantError(
      "invalid_grant_response",
      `Unexpected grant response (HTTP ${response.status}): no access_token or interact field`,
    );
  }

  /**
   * Continue a grant after user interaction (§5.1).
   * Called with the interact_ref obtained from the interaction callback.
   */
  async continueGrant(
    continueUri: string,
    continueAccessToken: string,
    interactRef: string,
    privateKey: KeyObject,
    keyId: string,
  ): Promise<GnapAccessToken> {
    const body = JSON.stringify({ interact_ref: interactRef });
    const contentDigest = computeContentDigestFromString(body);

    const headers = new Map<string, string>();
    headers.set("content-type", "application/json");
    headers.set("content-digest", contentDigest);
    headers.set("content-length", Buffer.byteLength(body).toString());
    headers.set("authorization", `GNAP ${continueAccessToken}`);

    const { signature, signatureInput } = await createHttpSignature({
      privateKey,
      keyId,
      method: "POST",
      targetUri: continueUri,
      headers,
      hasBody: true,
    });

    const response = await fetch(continueUri, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Content-Digest": contentDigest,
        "Content-Length": Buffer.byteLength(body).toString(),
        Authorization: `GNAP ${continueAccessToken}`,
        Signature: signature,
        "Signature-Input": signatureInput,
      },
      body,
    });

    const grantResponse = (await response.json()) as GnapGrantResponse;

    if (grantResponse.error) {
      throw new GnapGrantError(
        grantResponse.error.code,
        grantResponse.error.description,
      );
    }

    if (grantResponse.access_token) {
      return grantResponse.access_token;
    }

    throw new GnapGrantError(
      "invalid_continue_response",
      `Continue response did not include access_token (HTTP ${response.status})`,
    );
  }

  /**
   * Rotate an access token (§6.1).
   */
  async rotateToken(
    manageUrl: string,
    existingToken: string,
    privateKey: KeyObject,
    keyId: string,
  ): Promise<GnapAccessToken> {
    const headers = new Map<string, string>();
    headers.set("authorization", `GNAP ${existingToken}`);

    const { signature, signatureInput } = await createHttpSignature({
      privateKey,
      keyId,
      method: "POST",
      targetUri: manageUrl,
      headers,
      hasBody: false,
    });

    const response = await fetch(manageUrl, {
      method: "POST",
      headers: {
        Authorization: `GNAP ${existingToken}`,
        Signature: signature,
        "Signature-Input": signatureInput,
      },
    });

    const raw = (await response.json()) as Record<string, unknown>;

    // Support both bare token (RFC 9635) and wrapped { access_token: {...} } (Open Payments)
    const tokenResponse = (raw.access_token ?? raw) as GnapAccessToken;

    if (!tokenResponse.value) {
      throw new GnapGrantError(
        "invalid_rotation_response",
        `Token rotation failed (HTTP ${response.status})`,
      );
    }

    return tokenResponse;
  }

  /**
   * Revoke an access token (§6.2).
   */
  async revokeToken(
    manageUrl: string,
    existingToken: string,
    privateKey: KeyObject,
    keyId: string,
  ): Promise<void> {
    const headers = new Map<string, string>();
    headers.set("authorization", `GNAP ${existingToken}`);

    const { signature, signatureInput } = await createHttpSignature({
      privateKey,
      keyId,
      method: "DELETE",
      targetUri: manageUrl,
      headers,
      hasBody: false,
    });

    const response = await fetch(manageUrl, {
      method: "DELETE",
      headers: {
        Authorization: `GNAP ${existingToken}`,
        Signature: signature,
        "Signature-Input": signatureInput,
      },
    });

    if (!response.ok) {
      throw new GnapGrantError(
        "revocation_failed",
        `Token revocation failed (HTTP ${response.status})`,
      );
    }
  }
}
