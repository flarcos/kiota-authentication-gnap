/**
 * GNAP-specific error classes.
 */

export class GnapError extends Error {
  constructor(
    message: string,
    public readonly code?: string,
    public readonly statusCode?: number,
  ) {
    super(message);
    this.name = "GnapError";
  }
}

export class GnapGrantError extends GnapError {
  constructor(code: string, description?: string) {
    super(description ?? `GNAP grant error: ${code}`, code);
    this.name = "GnapGrantError";
  }
}

export class GnapInteractionRequiredError extends GnapError {
  constructor(
    public readonly redirectUrl: string,
    public readonly continueUri: string,
    public readonly continueAccessToken: string,
    public readonly finishNonce?: string,
  ) {
    super("GNAP grant requires user interaction");
    this.name = "GnapInteractionRequiredError";
  }
}

export class GnapTokenExpiredError extends GnapError {
  constructor() {
    super("GNAP access token has expired");
    this.name = "GnapTokenExpiredError";
  }
}

export class GnapSignatureError extends GnapError {
  constructor(message: string) {
    super(message);
    this.name = "GnapSignatureError";
  }
}
