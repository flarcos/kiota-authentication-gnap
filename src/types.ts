/**
 * GNAP (RFC 9635) types for grant requests, responses, and token management.
 * @see https://www.rfc-editor.org/rfc/rfc9635.html
 */

// ─── Key Formats (§7.1) ───

export interface GnapClientKey {
  /** JWK representation of the client's public key */
  jwk: JsonWebKey;
  /** Key proof method — we use "httpsig" for RFC 9421 */
  proof: "httpsig" | "mtls" | "jwsd" | "jws";
}

export interface GnapClientInstance {
  /** Client key for proving possession */
  key: GnapClientKey;
  /** Client identifier (e.g. wallet address URL) */
  class_id?: string;
  /** Display information */
  display?: {
    name?: string;
    uri?: string;
  };
}

// ─── Access Rights (§8) ───

export interface GnapAccessRight {
  /** Type of resource (e.g. "incoming-payment", "outgoing-payment", "quote") */
  type: string;
  /** Permitted actions (e.g. ["create", "read"]) */
  actions: string[];
  /** Resource owner identifier (e.g. wallet address URL) */
  identifier?: string;
  /** Specific limits on the access */
  limits?: Record<string, unknown>;
}

// ─── Grant Request (§2) ───

export interface GnapGrantRequest {
  /** Requested access token(s) */
  access_token: {
    access: GnapAccessRight[];
  };
  /** Client instance identification */
  client: string | GnapClientInstance;
  /** Interaction modes */
  interact?: {
    start: ("redirect" | "app" | "user_code" | "user_code_uri")[];
    finish?: {
      method: "redirect" | "push";
      uri: string;
      nonce: string;
    };
  };
}

// ─── Grant Response (§3) ───

export interface GnapAccessToken {
  /** Opaque access token value */
  value: string;
  /** Token management URL */
  manage?: string;
  /** Access rights granted */
  access: GnapAccessRight[];
  /** Seconds until expiration */
  expires_in?: number;
  /** Token flags */
  flags?: string[];
}

export interface GnapGrantResponse {
  /** Access token (for non-interactive grants or after continuation) */
  access_token?: GnapAccessToken;
  /** Continuation information */
  continue?: {
    uri: string;
    wait?: number;
    access_token: {
      value: string;
    };
  };
  /** Interaction information */
  interact?: {
    redirect?: string;
    app?: string;
    user_code?: string;
    user_code_uri?: string;
    finish?: string;
  };
  /** Dynamically bound instance identifier */
  instance_id?: string;
  /** Error response */
  error?: {
    code: string;
    description?: string;
  };
}

// ─── Token Store ───

export interface StoredGnapToken {
  /** The access token */
  token: GnapAccessToken;
  /** When the token was acquired (epoch ms) */
  acquiredAt: number;
  /** The authorization server URL this token was issued from */
  authServerUrl: string;
  /** The continue URI for this grant (if applicable) */
  continueUri?: string;
  /** The continue access token */
  continueAccessToken?: string;
}

// ─── Interaction ───

export interface InteractionResult {
  /** The interact_ref returned by the AS after user consent */
  interactRef: string;
  /** The interaction hash for verification */
  hash: string;
}

// ─── Provider Options ───

export interface GnapAuthenticationProviderOptions {
  /** Authorization Server grant endpoint URL */
  authServerUrl: string;
  /** Client's Ed25519 private key in PEM format or as CryptoKey */
  privateKey: CryptoKey | string;
  /** Client's Ed25519 public key in JWK format (derived from private if not provided) */
  publicKeyJwk?: JsonWebKey;
  /** Client identifier (e.g. wallet address URL for Open Payments) */
  clientIdentifier: string;
  /** Access rights to request in the grant */
  accessRights: GnapAccessRight[];
  /** Interaction configuration for interactive grants */
  interact?: {
    start: ("redirect" | "app")[];
    finish?: {
      method: "redirect" | "push";
      uri: string;
      nonce: string;
    };
  };
  /** Custom interaction handler (for redirect/polling flows) */
  interactionHandler?: InteractionHandler;
  /** Token store implementation (defaults to in-memory) */
  tokenStore?: GnapTokenStore;
  /** Allowed hosts for this auth provider */
  allowedHosts?: string[];
}

// ─── Interfaces ───

export interface InteractionHandler {
  /** Handle redirect-based interaction. Called when the AS returns a redirect URL. */
  handleRedirect(redirectUrl: string, nonce: string): Promise<InteractionResult>;
}

export interface GnapTokenStore {
  /** Get a cached token for the given key (typically auth server URL) */
  get(key: string): Promise<StoredGnapToken | undefined>;
  /** Store a token */
  set(key: string, token: StoredGnapToken): Promise<void>;
  /** Delete a token */
  delete(key: string): Promise<void>;
}
