import { describe, it, expect } from "vitest";
import { generateKeyPairSync, createPrivateKey } from "node:crypto";
import {
  exportPublicKeyJwk,
  computeJwkThumbprint,
  createGnapClientKey,
  loadPrivateKey,
} from "../src/keyManagement.js";

describe("Key Management", () => {
  it("should export public key as JWK", async () => {
    const { privateKey } = generateKeyPairSync("ed25519");
    const jwk = await exportPublicKeyJwk(privateKey);

    expect(jwk.kty).toBe("OKP");
    expect(jwk.crv).toBe("Ed25519");
    expect((jwk as any).x).toBeDefined();
    // Public key should not contain private component
    expect((jwk as any).d).toBeUndefined();
  });

  it("should compute JWK thumbprint", async () => {
    const { privateKey } = generateKeyPairSync("ed25519");
    const jwk = await exportPublicKeyJwk(privateKey);
    const thumbprint = computeJwkThumbprint(jwk);

    // Should be a base64url string
    expect(thumbprint).toMatch(/^[A-Za-z0-9_-]+$/);
    // SHA-256 produces 32 bytes = 43 base64url chars (without padding)
    expect(thumbprint.length).toBe(43);
  });

  it("should produce consistent thumbprints", async () => {
    const { privateKey } = generateKeyPairSync("ed25519");
    const jwk = await exportPublicKeyJwk(privateKey);

    const thumbprint1 = computeJwkThumbprint(jwk);
    const thumbprint2 = computeJwkThumbprint(jwk);
    expect(thumbprint1).toBe(thumbprint2);
  });

  it("should create GNAP client key with all fields", async () => {
    const { privateKey } = generateKeyPairSync("ed25519");
    const result = await createGnapClientKey(privateKey);

    expect(result.jwk.kty).toBe("OKP");
    expect(result.jwk.crv).toBe("Ed25519");
    expect(result.keyId).toBeDefined();
    expect(result.keyId.length).toBe(43);
    expect(result.privateKey).toBe(privateKey);
  });

  it("should load private key from PEM string", async () => {
    const { privateKey } = generateKeyPairSync("ed25519");
    const pem = privateKey.export({ type: "pkcs8", format: "pem" }) as string;

    const loaded = await loadPrivateKey(pem);
    expect(loaded).toBeDefined();

    // Verify it produces the same JWK
    const jwk1 = await exportPublicKeyJwk(privateKey);
    const jwk2 = await exportPublicKeyJwk(loaded);
    expect((jwk1 as any).x).toBe((jwk2 as any).x);
  });
});
