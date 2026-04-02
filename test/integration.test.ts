/**
 * Integration tests against the Open Payments test environment.
 *
 * These tests verify our GNAP implementation against live servers:
 * - Wallet address resolution (unauthenticated)
 * - Grant request signing and submission
 * - HTTP Message Signature correctness
 *
 * Test server: https://ilp.interledger-test.dev
 * Auth server: discovered dynamically from wallet address
 */

import { describe, it, expect, beforeAll } from "vitest";
import { generateKeyPairSync, createPrivateKey, createPublicKey, type KeyObject } from "node:crypto";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import {
  computeContentDigestFromString,
  createHttpSignature,
  exportPublicKeyJwk,
  computeJwkThumbprint,
} from "../src/index.js";

// ─── User's wallet on the OP test network ───
const TEST_WALLET_ADDRESS = "https://ilp.interledger-test.dev/f1d23a83";

describe("Open Payments Test Server Integration", () => {
  let privateKey: KeyObject;
  let publicKeyJwk: JsonWebKey;
  let keyId: string;

  beforeAll(async () => {
    // Load the wallet-generated Ed25519 private key
    const pem = readFileSync(resolve(__dirname, "../test-private-key.pem"), "utf-8");
    privateKey = createPrivateKey({ key: pem, format: "pem", type: "pkcs8" });
    publicKeyJwk = await exportPublicKeyJwk(privateKey);

    // Use the kid from the wallet's JWKS endpoint (not JWK thumbprint)
    // The AS validates signatures against its JWKS, which uses a UUID kid
    const jwksRes = await fetch(TEST_WALLET_ADDRESS + "/jwks.json");
    const jwks = (await jwksRes.json()) as { keys: { kid: string; x: string }[] };
    keyId = jwks.keys[0].kid;
    console.log("Using JWKS key ID:", keyId);
  });

  describe("Wallet Address Resolution", () => {
    it("should resolve a wallet address to JSON", async () => {
      const response = await fetch(TEST_WALLET_ADDRESS, {
        headers: {
          Accept: "application/json",
        },
      });

      expect(response.status).toBe(200);

      const data = (await response.json()) as Record<string, unknown>;

      // Verify the wallet address response structure
      expect(data.id).toBeDefined();
      expect(data.authServer).toBeDefined();
      expect(data.resourceServer).toBeDefined();
      expect(data.assetCode).toBeDefined();
      expect(data.assetScale).toBeDefined();

      console.log("Wallet address resolved:");
      console.log(`  id: ${data.id}`);
      console.log(`  authServer: ${data.authServer}`);
      console.log(`  resourceServer: ${data.resourceServer}`);
      console.log(`  assetCode: ${data.assetCode}`);
      console.log(`  assetScale: ${data.assetScale}`);
    });

    it("should discover auth server URL from wallet address", async () => {
      const response = await fetch(TEST_WALLET_ADDRESS, {
        headers: { Accept: "application/json" },
      });

      const data = (await response.json()) as Record<string, unknown>;
      const authServer = data.authServer as string;

      expect(authServer).toBeDefined();
      expect(authServer).toMatch(/^https:\/\//);
      // The auth server should be reachable
      console.log(`Auth server discovered: ${authServer}`);
    });
  });

  describe("GNAP Grant Request", () => {
    it("should send a properly signed grant request to the auth server", async () => {
      // Step 1: Discover auth server from wallet address
      const walletResponse = await fetch(TEST_WALLET_ADDRESS, {
        headers: { Accept: "application/json" },
      });
      const walletData = (await walletResponse.json()) as Record<string, unknown>;
      const authServer = walletData.authServer as string;

      // Step 2: Build GNAP grant request
      // Open Payments client formats:
      // - string (wallet address URL) — backwards compatible, works with test server
      // - { walletAddress: "..." } — new format for interactive grants
      // - { jwk: {...} } — directed identity, for non-interactive grants
      //
      // The test server requires a registered wallet address with a 
      // JWKS endpoint at {walletAddress}/jwks.json that contains our public key.
      // Since we're using an ephemeral key, we use the string format
      // and expect the AS to reject based on key mismatch (not schema validation).
      const grantRequest = {
        access_token: {
          access: [
            {
              type: "incoming-payment",
              actions: ["create", "read", "list"],
              identifier: walletData.id,
            },
          ],
        },
        client: TEST_WALLET_ADDRESS,
      };

      const body = JSON.stringify(grantRequest);
      const contentDigest = computeContentDigestFromString(body);
      const contentLength = Buffer.byteLength(body).toString();

      // Step 3: Sign the request with RFC 9421
      const headers = new Map<string, string>();
      headers.set("content-type", "application/json");
      headers.set("content-digest", contentDigest);
      headers.set("content-length", contentLength);

      const { signature, signatureInput } = await createHttpSignature({
        privateKey,
        keyId,
        method: "POST",
        targetUri: authServer + "/",
        headers,
        hasBody: true,
      });

      // Step 4: Send the grant request
      console.log(`\nSending grant request to: ${authServer}/`);
      console.log(`Content-Digest: ${contentDigest}`);
      console.log(`Signature-Input: ${signatureInput}`);

      const grantResponse = await fetch(authServer + "/", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Content-Digest": contentDigest,
          "Content-Length": contentLength,
          Signature: signature,
          "Signature-Input": signatureInput,
        },
        body,
      });

      const responseData = await grantResponse.json();
      console.log(`\nGrant response (HTTP ${grantResponse.status}):`);
      console.log(JSON.stringify(responseData, null, 2));

      // Now using the real wallet key, we expect HTTP 200 with an access token
      expect(grantResponse.status).toBe(200);
      expect(responseData.access_token).toBeDefined();
      expect(responseData.access_token.value).toBeDefined();
      console.log("\n✅ GNAP grant succeeded!");
      console.log(`   Token: ${responseData.access_token.value.substring(0, 20)}...`);
      console.log(`   Expires in: ${responseData.access_token.expires_in}s`);
      if (responseData.access_token.manage) {
        console.log(`   Manage URL: ${responseData.access_token.manage}`);
      }
      // - 401: key not recognized (expected with unregistered key)
      //
    });

    it("should produce valid signature structure", async () => {
      const headers = new Map<string, string>();
      headers.set("content-type", "application/json");
      headers.set("content-digest", "sha-256=:test=:");
      headers.set("content-length", "42");

      const result = await createHttpSignature({
        privateKey,
        keyId,
        method: "POST",
        targetUri: "https://auth.interledger-test.dev/",
        headers,
        hasBody: true,
      });

      // Verify signature format: sig1=:base64:
      expect(result.signature).toMatch(/^sig1=:[A-Za-z0-9+/]+=*:$/);

      // Verify signature-input format matches OP: keyid before created, no alg
      expect(result.signatureInput).toMatch(
        /^sig1=\("@method" "@target-uri" "content-digest" "content-length" "content-type"\);keyid="[^"]+";created=\d+$/,
      );
    });
  });

  describe("Content-Digest Verification", () => {
    it("should produce consistent digests for GNAP request bodies", () => {
      const body = JSON.stringify({
        access_token: {
          access: [
            { type: "incoming-payment", actions: ["create"] },
          ],
        },
        client: {
          key: { jwk: publicKeyJwk, proof: "httpsig" },
        },
      });

      const digest1 = computeContentDigestFromString(body);
      const digest2 = computeContentDigestFromString(body);
      expect(digest1).toBe(digest2);
      expect(digest1).toMatch(/^sha-256=:[A-Za-z0-9+/]+=*:$/);
    });
  });
});
