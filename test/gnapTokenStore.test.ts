import { describe, it, expect } from "vitest";
import { InMemoryGnapTokenStore } from "../src/gnapTokenStore.js";
import type { StoredGnapToken } from "../src/types.js";

function makeToken(overrides?: Partial<StoredGnapToken>): StoredGnapToken {
  return {
    token: {
      value: "test-token-value",
      access: [{ type: "incoming-payment", actions: ["create"] }],
      expires_in: 3600,
      manage: "https://auth.example.com/manage/token123",
    },
    acquiredAt: Date.now(),
    authServerUrl: "https://auth.example.com/",
    ...overrides,
  };
}

describe("InMemoryGnapTokenStore", () => {
  it("should store and retrieve tokens", async () => {
    const store = new InMemoryGnapTokenStore();
    const token = makeToken();

    await store.set("key1", token);
    const retrieved = await store.get("key1");

    expect(retrieved).toBeDefined();
    expect(retrieved!.token.value).toBe("test-token-value");
  });

  it("should return undefined for missing keys", async () => {
    const store = new InMemoryGnapTokenStore();
    const result = await store.get("nonexistent");
    expect(result).toBeUndefined();
  });

  it("should delete tokens", async () => {
    const store = new InMemoryGnapTokenStore();
    await store.set("key1", makeToken());
    await store.delete("key1");
    const result = await store.get("key1");
    expect(result).toBeUndefined();
  });

  it("should return undefined for expired tokens", async () => {
    const store = new InMemoryGnapTokenStore();
    const expiredToken = makeToken({
      acquiredAt: Date.now() - 7200 * 1000, // 2 hours ago
      token: {
        value: "expired-token",
        access: [],
        expires_in: 3600, // 1 hour TTL
      },
    });

    await store.set("key1", expiredToken);
    const result = await store.get("key1");
    expect(result).toBeUndefined();
  });

  it("should return valid tokens that haven't expired", async () => {
    const store = new InMemoryGnapTokenStore();
    const freshToken = makeToken({
      acquiredAt: Date.now() - 60 * 1000, // 1 minute ago
      token: {
        value: "fresh-token",
        access: [],
        expires_in: 3600, // 1 hour TTL
      },
    });

    await store.set("key1", freshToken);
    const result = await store.get("key1");
    expect(result).toBeDefined();
    expect(result!.token.value).toBe("fresh-token");
  });

  it("should handle tokens without expiration", async () => {
    const store = new InMemoryGnapTokenStore();
    const noExpiryToken = makeToken({
      token: {
        value: "no-expiry-token",
        access: [],
        // No expires_in
      },
    });

    await store.set("key1", noExpiryToken);
    const result = await store.get("key1");
    expect(result).toBeDefined();
  });
});
