/**
 * In-memory GNAP token store.
 */

import type { GnapTokenStore, StoredGnapToken } from "./types.js";

export class InMemoryGnapTokenStore implements GnapTokenStore {
  private store = new Map<string, StoredGnapToken>();

  async get(key: string): Promise<StoredGnapToken | undefined> {
    const stored = this.store.get(key);
    if (!stored) return undefined;

    // Check if token has expired
    if (stored.token.expires_in) {
      const elapsed = (Date.now() - stored.acquiredAt) / 1000;
      if (elapsed >= stored.token.expires_in) {
        this.store.delete(key);
        return undefined;
      }
    }

    return stored;
  }

  async set(key: string, token: StoredGnapToken): Promise<void> {
    this.store.set(key, token);
  }

  async delete(key: string): Promise<void> {
    this.store.delete(key);
  }
}
