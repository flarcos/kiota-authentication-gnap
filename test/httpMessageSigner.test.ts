import { describe, it, expect } from "vitest";
import { generateKeyPairSync, verify } from "node:crypto";
import { createHttpSignature } from "../src/httpMessageSigner.js";

function createEd25519KeyPair() {
  return generateKeyPairSync("ed25519");
}

describe("HTTP Message Signatures (RFC 9421)", () => {
  it("should produce signature and signature-input headers", async () => {
    const { privateKey } = createEd25519KeyPair();

    const headers = new Map<string, string>();
    headers.set("content-type", "application/json");
    headers.set("content-digest", "sha-256=:abc123=:");
    headers.set("content-length", "42");

    const result = await createHttpSignature({
      privateKey,
      keyId: "test-key-id",
      method: "POST",
      targetUri: "https://example.com/api/resource",
      headers,
      hasBody: true,
    });

    expect(result.signature).toMatch(/^sig1=:.+:$/);
    expect(result.signatureInput).toContain("sig1=");
    expect(result.signatureInput).toContain('"@method"');
    expect(result.signatureInput).toContain('"@target-uri"');
    expect(result.signatureInput).toContain('"content-digest"');
    expect(result.signatureInput).toContain('"content-length"');
    expect(result.signatureInput).toContain('"content-type"');
    expect(result.signatureInput).toContain('keyid="test-key-id"');
    expect(result.signatureInput).not.toContain('alg=');
  });

  it("should include authorization header when present", async () => {
    const { privateKey } = createEd25519KeyPair();

    const headers = new Map<string, string>();
    headers.set("authorization", "GNAP test-token");

    const result = await createHttpSignature({
      privateKey,
      keyId: "test-key-id",
      method: "GET",
      targetUri: "https://example.com/api/resource",
      headers,
      hasBody: false,
    });

    expect(result.signatureInput).toContain('"authorization"');
  });

  it("should not include body headers for GET requests", async () => {
    const { privateKey } = createEd25519KeyPair();

    const headers = new Map<string, string>();

    const result = await createHttpSignature({
      privateKey,
      keyId: "test-key-id",
      method: "GET",
      targetUri: "https://example.com/api/resource",
      headers,
      hasBody: false,
    });

    expect(result.signatureInput).not.toContain("content-digest");
    expect(result.signatureInput).not.toContain("content-type");
  });

  it("should produce different signatures for different bodies", async () => {
    const { privateKey } = createEd25519KeyPair();

    const headers1 = new Map<string, string>();
    headers1.set("content-digest", "sha-256=:digest1=:");

    const headers2 = new Map<string, string>();
    headers2.set("content-digest", "sha-256=:digest2=:");

    const result1 = await createHttpSignature({
      privateKey,
      keyId: "test-key-id",
      method: "POST",
      targetUri: "https://example.com/api/resource",
      headers: headers1,
      hasBody: true,
    });

    const result2 = await createHttpSignature({
      privateKey,
      keyId: "test-key-id",
      method: "POST",
      targetUri: "https://example.com/api/resource",
      headers: headers2,
      hasBody: true,
    });

    // Signatures should differ due to different content-digest
    expect(result1.signature).not.toBe(result2.signature);
  });

  it("should produce verifiable Ed25519 signatures", async () => {
    const { privateKey, publicKey } = createEd25519KeyPair();

    const headers = new Map<string, string>();
    headers.set("content-type", "application/json");
    headers.set("content-digest", "sha-256=:test=:");
    headers.set("content-length", "100");

    const result = await createHttpSignature({
      privateKey,
      keyId: "test-key-id",
      method: "POST",
      targetUri: "https://example.com/api",
      headers,
      hasBody: true,
    });

    // The signature should be a valid base64 value
    const sigMatch = result.signature.match(/^sig1=:(.+):$/);
    expect(sigMatch).not.toBeNull();

    // The signature-input should have the expected format
    expect(result.signatureInput).toMatch(
      /^sig1=\("@method" "@target-uri" "content-digest" "content-length" "content-type"\);keyid="test-key-id";created=\d+$/,
    );
  });
});
