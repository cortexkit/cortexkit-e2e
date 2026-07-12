export interface NativeServiceAccountTokenReviewAuthority {
  tokenSha256: string;
  audience: string;
  podUid: string;
  namespace: string;
  serviceAccountName: string;
  containerName: string;
  expiresAt: string;
  reviewUid: string;
  reviewResourceVersion: string;
}

export interface NativeSpawnConsumeAuthority {
  clockId: string;
  bootId: string;
  consumeTicks: number;
  consumeEpoch: number;
  consumePosition: Record<string, unknown>;
}

export interface NativeTokenRequestResponseAuthority {
  tokenResponseSha256: string;
  audience: string;
  podUid: string;
  expiresAt: string;
  requestUid: string;
  requestResourceVersion: string;
}

function unavailable(name: string): never {
  throw new Error(`${name} authority is unavailable until its native Kubernetes or durable verifier exists`);
}

export function verifyServiceAccountTokenReviewAuthority(_proof: never): NativeServiceAccountTokenReviewAuthority {
  return unavailable("service-account TokenReview");
}

export function verifyGrantLifecycleAuthority(_proof: never): Record<string, unknown> {
  return unavailable("grant lifecycle");
}

export function verifySpawnLifecycleAuthority(_proof: never): Record<string, unknown> {
  return unavailable("spawn lifecycle");
}

export function verifyHostWitnessEnrollmentAuthority(_proof: never): Record<string, unknown> {
  return unavailable("host-witness enrollment");
}

export function verifySpawnConsumeAuthority(_proof: never): NativeSpawnConsumeAuthority {
  return unavailable("spawn monotonic consume");
}

export function verifyTokenRequestResponseAuthority(_proof: never): NativeTokenRequestResponseAuthority {
  return unavailable("TokenRequest response");
}
