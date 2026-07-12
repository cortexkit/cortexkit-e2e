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
  reviewedAt: string;
  validAtReview: boolean;
  freshnessVerified: boolean;
  observedBeforeExpiry: boolean;
}

export interface NativeSpawnConsumeAuthority {
  clockId: string;
  bootId: string;
  consumeTicks: number;
  consumeEpoch: number;
  consumePosition: Record<string, unknown>;
}

export interface NativeExecutorEadDecisionAuthority {
  campaignId: string;
  admissionHeadSha256: string;
  credentiallessAttestationSha256: string;
  executorEpochAdmissionSha256: string;
  executorEpochAdmissionPosition: Record<string, unknown>;
  eadEvidenceSha256: string;
  credentialLeaseSha256: string;
  executorPodUid: string;
  tokenResponseSha256: string;
  tokenAudience: string;
  tokenExpiresAt: string;
  durableDecisionPosition: Record<string, unknown>;
  durableHeadSha256: string;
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

export function verifyExecutorEadDecisionAuthority(_proof: never): NativeExecutorEadDecisionAuthority {
  return unavailable("executor EAD decision");
}
