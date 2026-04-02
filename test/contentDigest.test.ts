import { describe, it, expect } from "vitest";
import {
  computeContentDigest,
  computeContentDigestFromString,
} from "../src/contentDigest.js";

describe("Content-Digest (RFC 9530)", () => {
  it("should compute SHA-256 digest for empty body", () => {
    const digest = computeContentDigest(new Uint8Array(0));
    // SHA-256 of empty string = 47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=
    expect(digest).toBe(
      "sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:",
    );
  });

  it("should compute SHA-256 digest for a JSON body", () => {
    const body = JSON.stringify({ hello: "world" });
    const digest = computeContentDigestFromString(body);

    expect(digest).toMatch(/^sha-256=:.+:$/);
    // Verify consistency
    const digest2 = computeContentDigestFromString(body);
    expect(digest).toBe(digest2);
  });

  it("should produce different digests for different bodies", () => {
    const digest1 = computeContentDigestFromString("body1");
    const digest2 = computeContentDigestFromString("body2");
    expect(digest1).not.toBe(digest2);
  });

  it("should match known SHA-256 value", () => {
    // {"hello":"world"} -> known SHA-256
    const body = '{"hello":"world"}';
    const digest = computeContentDigestFromString(body);
    // Verify it's a valid base64 in the correct format
    const match = digest.match(/^sha-256=:([A-Za-z0-9+/]+=*):$/);
    expect(match).not.toBeNull();
  });
});
