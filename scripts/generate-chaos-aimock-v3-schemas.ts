import { writeFileSync } from "node:fs";
import { CHAOS_AIMOCK_V3_SCHEMA_FIELDS, type ChaosAimockV3SchemaVersion } from "../src/chaos/aimock-authority-v3.js";

const SHA = { type: "string", pattern: "^[0-9a-f]{64}$" } as const;
const U64 = { type: "string", pattern: "^(0|[1-9][0-9]*)$", maxLength: 20 } as const;
const POSITIVE_U64 = { type: "string", pattern: "^[1-9][0-9]*$", maxLength: 20 } as const;
const BASE64 = { type: "string", pattern: "^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$" } as const;
const IDENTITY = { type: "string", minLength: 1, maxLength: 256 } as const;
const nullable = (schema: object) => ({ anyOf: [schema, { type: "null" }] });
const exactObject = (properties: Record<string, unknown>, required = Object.keys(properties)) => ({ type: "object", additionalProperties: false, required, properties });
const fileIdentity = exactObject({ device: POSITIVE_U64, inode: POSITIVE_U64 });
const receipt = exactObject({ journalId: { enum: ["aimock-authority.v3.jsonl", "aimock-episodes.v3.jsonl", "aimock-commands.v3.jsonl", "aimock-audit.v3.jsonl"] }, fileIdentity, sequence: POSITIVE_U64, startOffset: U64, endOffset: POSITIVE_U64, framedLength: POSITIVE_U64, previousHeadDigest: SHA, payloadSha256: SHA, frameDigest: SHA, headDigest: SHA });
const episodeCut = exactObject({ episodeState: { enum: ["NoEpisode", "Armed", "Held", "ReleaseAuthorized", "AbortAuthorized", "DeliveryStarted", "Delivered", "Aborted", "Abandoned", "DeliveryAmbiguous"] }, storeAppendReceipt: nullable(receipt) });
const armReceipt = exactObject({ fileIdentity, parentDirectoryIdentity: fileIdentity, canonicalByteLength: POSITIVE_U64, commandBundleSha256: SHA, fileFsyncCompleted: { const: true }, parentDirectoryFsyncCompleted: { const: true } });
const receiverIdentity = exactObject({ receiverId: IDENTITY, receiverIncarnation: IDENTITY, receiverSpkiSha256: SHA });
const phaseAdmission = exactObject({ phaseId: IDENTITY, phaseAdmissionSha256: SHA, admittedAtHeadSha256: SHA });
const generations = exactObject({ rootGeneration: { type: "integer", minimum: 1, maximum: Number.MAX_SAFE_INTEGER }, storageGeneration: { type: "integer", minimum: 1, maximum: Number.MAX_SAFE_INTEGER }, witnessValidityEpoch: { type: "integer", minimum: 1, maximum: Number.MAX_SAFE_INTEGER } });
const executorFence = exactObject({ executorTerm: { type: "integer", minimum: 1, maximum: Number.MAX_SAFE_INTEGER }, leaseAcquisitionId: IDENTITY, leaseAcquisitionTokenSha256: SHA, fenceHeadSha256: SHA });
const armSpec = exactObject({ matcherSha256: SHA, responseScriptContentType: IDENTITY, responseScriptBytesBase64: { ...BASE64, maxLength: Math.ceil(4 * 1024 * 1024 / 3) * 4 }, responseScriptSha256: SHA, responseScriptByteLength: POSITIVE_U64, boundClientRef: IDENTITY, clientBindingId: IDENTITY });
const reducerFact = { oneOf: [exactObject({ kind: { const: "ArmLatchAccepted" }, matcherSha256: SHA }), exactObject({ kind: { const: "ReleaseLatchAccepted" }, heldReceipt: receipt }), exactObject({ kind: { const: "AbortLatchAccepted" }, abortAuthorizedReceipt: receipt })] };
const exactAbortHandler = exactObject({ kind: { const: "ExactHandlerAttempt" }, handlerId: IDENTITY, attempt: { type: "integer", minimum: 1, maximum: 2 }, providerRequestIdentitySha256: SHA, handlerEnteredReceipt: receipt });
const abortProof = exactObject({ abortAuthorizedPriorReceipt: receipt, actionIdentitySha256: SHA, actionEnvelopeSha256: SHA, controlRequestSha256: SHA, witnessEnvelopeSha256: SHA, freshnessLeaseEnvelopeSha256: SHA, receiverEnrollmentDigest: SHA, processActivationDigest: SHA, signingFreshnessLeaseDigest: SHA, signingAdmissionHeadDigest: SHA, handlerIdentity: exactAbortHandler, completionCause: { const: "SignedAbortBeforeDelivery" } });
const deathProofPayload = exactObject({ actionId: IDENTITY, episode: { type: "integer", minimum: 1, maximum: Number.MAX_SAFE_INTEGER }, expectedPriorStoreReceipt: receipt, expectedPriorState: { enum: ["Armed", "Held", "ReleaseAuthorized", "AbortAuthorized", "DeliveryStarted"] }, proofId: IDENTITY, enrollmentId: IDENTITY, witnessRef: IDENTITY, outcome: { const: "conclusive-death" }, boundClientRef: IDENTITY, clientBindingId: IDENTITY, handlerRef: nullable(IDENTITY), clientRef: nullable(IDENTITY), processRef: nullable(IDENTITY), clientIncarnationRef: IDENTITY, handlerIncarnationRef: nullable(IDENTITY), lockedProviderIdentityDigest: nullable(SHA), attempt: { type: "integer", minimum: 0, maximum: 2 }, handlerEnteredReceipt: nullable(receipt), currentAttemptReceipt: nullable(receipt), clientHostPid: { type: "integer", minimum: 1, maximum: Number.MAX_SAFE_INTEGER }, clientHostStart: POSITIVE_U64, receiverEnrollmentDigest: SHA, processActivationDigest: SHA, admissionHeadDigest: SHA, deathEnvelopeSha256: SHA, freshnessLeaseEnvelopeSha256: SHA });

const constants: Readonly<Record<string, Readonly<Record<string, unknown>>>> = {
  "chaos.aimock-command-bundle/v3": { operation: { enum: ["ArmLatch", "ReleaseLatch", "AbortLatch"] } },
  "chaos.aimock-command-applied/v3": { kind: { const: "CommandApplied" }, operation: { enum: ["ArmLatch", "ReleaseLatch", "AbortLatch"] } },
  "chaos.aimock-command-prepared/v1": { operation: { enum: ["ArmLatch", "ReleaseLatch", "AbortLatch"] }, preparedResultStatus: { const: "Prepared" } },
  "chaos.aimock-command-committed/v3": { operation: { enum: ["ArmLatch", "ReleaseLatch", "AbortLatch"] }, resultStatus: { const: "Accepted" } },
  "chaos.aimock-attestation-stored/v3": { operation: { enum: ["ArmLatch", "ReleaseLatch", "AbortLatch"] }, resultStatus: { const: "Accepted" } },
  "chaos.aimock-command-rejected/v3": { operation: { enum: ["ArmLatch", "ReleaseLatch", "AbortLatch"] }, rejectionResultStatus: { const: "Rejected" } },
  "chaos.aimock-command-preparation-abandoned/v1": { operation: { enum: ["ArmLatch", "ReleaseLatch", "AbortLatch"] }, abandonmentResultStatus: { const: "PreparationAbandoned" } },
  "chaos.aimock-aborted/v3": { kind: { const: "Aborted" }, terminalState: { const: "Aborted" }, cause: { const: "SignedAbortBeforeDelivery" } },
  "chaos.aimock-abandoned/v3": { kind: { const: "Abandoned" }, terminalState: { const: "Abandoned" }, cause: { enum: ["UpstreamFailedBeforeDelivery", "ClientLostBeforeDelivery", "ServiceShutdownBeforeDelivery", "CrashRecoveredBeforeDelivery", "CrashRecoveredBeforeAbortTerminal", "AuthorityRevokedBeforeDelivery"] } },
};
function property(schema: ChaosAimockV3SchemaVersion, field: string): unknown {
  const constant = constants[schema]?.[field]; if (constant !== undefined) return constant;
  if (field === "schemaVersion") return { const: schema };
  if (field === "protocolVersion") return { const: 3 };
  if (field === "signerRole") return { enum: ["controller", "runner", "host-witness", "admission-signer", "authority-sidecar"] };
  if (field === "proofPayload") return deathProofPayload;
  if (field === "priorJournal" || field === "expectedPriorJournal") return episodeCut;
  if (["prospectiveCommittedT1", "preparationReceipt", "committedT1Receipt", "commandCommittedT2Receipt", "expectedPriorStoreReceipt", "oldDeathFrameReceipt", "priorStoreReceipt"].includes(field)) return receipt;
  if (field === "armT0PublicationReceipt") return armReceipt;
  if (field === "expectedReceiver") return receiverIdentity;
  if (field === "phaseAdmission") return phaseAdmission;
  if (field === "generations") return generations;
  if (field === "executorFence") return executorFence;
  if (field === "armSpec") return armSpec;
  if (field === "reducerFact") return reducerFact;
  if (field === "completeAuthorizedAbortProof") return abortProof;
  if (field === "currentEpisode") return nullable(exactObject({ episode: { type: "integer", minimum: 1, maximum: Number.MAX_SAFE_INTEGER }, state: { enum: ["Armed", "Held", "ReleaseAuthorized", "AbortAuthorized", "DeliveryStarted"] }, storeAppendReceipt: receipt }));
  if (field === "terminalCause" || field === "providerRequestIdentitySha256" || field === "diagnosticDetail") return nullable(field === "diagnosticDetail" ? { type: "string", maxLength: 512 } : field.endsWith("Sha256") ? SHA : IDENTITY);
  if (field.endsWith("Sha256") || field.endsWith("Digest")) return SHA;
  if (field.endsWith("Base64")) return { ...BASE64, maxLength: schema === "chaos.aimock-control-request/v3" ? Math.ceil(1024 * 1024 / 3) * 4 : Math.ceil(16 * 1024 * 1024 / 3) * 4 };
  if (["responseScriptByteLength", "clientHostStart", "newClientHostStart"].includes(field)) return POSITIVE_U64;
  if (field === "storageGeneration") return nullable({ type: "integer", minimum: 1, maximum: Number.MAX_SAFE_INTEGER });
  if (["episode", "attempt", "newClientHostPid", "clientHostPid", "executorTerm", "witnessValidityEpoch", "rootGeneration", "storageGeneration"].includes(field)) return { type: "integer", minimum: field === "attempt" ? 0 : 1, maximum: Number.MAX_SAFE_INTEGER };
  if (["acceptedOrdinal", "prospectiveAcceptedOrdinal"].includes(field)) return { type: "integer", minimum: 1, maximum: Number.MAX_SAFE_INTEGER };
  if (field === "universe") return { type: "integer", minimum: 0, maximum: Number.MAX_SAFE_INTEGER };
  if (field === "responseStatus") return { type: "integer", minimum: 100, maximum: 599 };
  if (field === "operation") return { enum: ["ArmLatch", "ReleaseLatch", "AbortLatch"] };
  if (field === "resultingState" || field === "expectedPriorState" || field === "priorState") return { enum: ["NoEpisode", "Armed", "Held", "ReleaseAuthorized", "AbortAuthorized", "DeliveryStarted", "Delivered", "Aborted", "Abandoned", "DeliveryAmbiguous"] };
  if (field === "signatureBase64") return { ...BASE64, minLength: 88, maxLength: 88 };
  return IDENTITY;
}
const filenames: Readonly<Record<ChaosAimockV3SchemaVersion, string>> = {
  "chaos.action-identity/v3": "action-identity.v3.schema.json", "chaos.signed-control-envelope/v3": "signed-control-envelope.v3.schema.json", "chaos.aimock-witness/v3": "aimock-witness.v3.schema.json", "chaos.aimock-freshness-lease/v3": "aimock-freshness-lease.v3.schema.json", "chaos.aimock-control-request/v3": "aimock-control-request.v3.schema.json", "chaos.aimock-command-bundle/v3": "aimock-command-bundle.v3.schema.json", "chaos.aimock-command-record/v3": "aimock-command-record.v3.schema.json", "chaos.aimock-receiver-attestation/v3": "aimock-receiver-attestation.v3.schema.json", "chaos.aimock-command-applied/v3": "aimock-command-applied.v3.schema.json", "chaos.aimock-command-prepared/v1": "aimock-command-prepared.v1.schema.json", "chaos.aimock-command-preparation-abandoned/v1": "aimock-command-preparation-abandoned.v1.schema.json", "chaos.aimock-command-committed/v3": "aimock-command-committed.v3.schema.json", "chaos.aimock-attestation-stored/v3": "aimock-attestation-stored.v3.schema.json", "chaos.aimock-command-rejected/v3": "aimock-command-rejected.v3.schema.json", "chaos.aimock-client-death-attested/v1": "aimock-client-death-attested.v1.schema.json", "chaos.aimock-death-proof/v1": "aimock-death-proof.v1.schema.json", "chaos.aimock-client-replacement-eligibility/v1": "aimock-client-replacement-eligibility.v1.schema.json", "chaos.aimock-aborted/v3": "aimock-aborted.v3.schema.json", "chaos.aimock-abandoned/v3": "aimock-abandoned.v3.schema.json",
};
for (const [schema, fields] of Object.entries(CHAOS_AIMOCK_V3_SCHEMA_FIELDS) as Array<[ChaosAimockV3SchemaVersion, readonly string[]]>) {
  const properties = Object.fromEntries(fields.map((field) => [field, property(schema, field)]));
  writeFileSync(`src/chaos/schema/${filenames[schema]}`, `${JSON.stringify({ $schema: "http://json-schema.org/draft-07/schema#", title: schema, type: "object", additionalProperties: false, required: fields, properties }, null, 2)}\n`);
}
writeFileSync("src/chaos/schema/native-store-frame.v3.schema.json", `${JSON.stringify({ $schema: "http://json-schema.org/draft-07/schema#", title: "chaos.native-store-frame/v3", type: "object", additionalProperties: false, required: ["version", "journalId", "sequence", "previousHeadDigest", "payloadBase64", "payloadSha256", "headDigest"], properties: { version: { const: "chaos.native-store-frame/v3" }, journalId: receipt.properties.journalId, sequence: POSITIVE_U64, previousHeadDigest: SHA, payloadBase64: BASE64, payloadSha256: SHA, headDigest: SHA } }, null, 2)}\n`);

const externalEnvelopeProperties = (schemaVersion: string) => ({ schemaVersion: { const: schemaVersion }, signerRole: { const: "host-witness" }, signerKeyId: IDENTITY, signerSpkiSha256: SHA, payloadBase64: { ...BASE64, maxLength: Math.ceil(1024 * 1024 / 3) * 4 }, payloadSha256: SHA, signatureBase64: { ...BASE64, minLength: 88, maxLength: 88 } });
for (const [filename, schemaVersion] of [["aimock-client-death-envelope-signed.v1.schema.json", "chaos.aimock-client-death-envelope-signed/v1"], ["aimock-client-replacement-eligibility-envelope.v1.schema.json", "chaos.aimock-client-replacement-eligibility-envelope/v1"]] as const) writeFileSync(`src/chaos/schema/${filename}`, `${JSON.stringify({ $schema: "http://json-schema.org/draft-07/schema#", title: schemaVersion, ...exactObject(externalEnvelopeProperties(schemaVersion)) }, null, 2)}\n`);
const deathObservation = exactObject({ schemaVersion: { const: "chaos.aimock-client-death-envelope/v1" }, eventId: IDENTITY, campaignId: IDENTITY, scenarioId: { const: "C12" }, universe: { type: "integer", minimum: 0, maximum: Number.MAX_SAFE_INTEGER }, episode: { type: "integer", minimum: 1, maximum: Number.MAX_SAFE_INTEGER }, actionId: IDENTITY, expectedPriorState: { enum: ["Armed", "Held", "ReleaseAuthorized", "AbortAuthorized", "DeliveryStarted"] }, expectedPriorStoreReceipt: receipt, attempt: { type: "integer", minimum: 0, maximum: 2 }, clientHostPid: { type: "integer", minimum: 1, maximum: Number.MAX_SAFE_INTEGER }, clientHostStart: POSITIVE_U64, receiverEnrollmentDigest: SHA, processActivationDigest: SHA, admissionHeadDigest: SHA });
writeFileSync("src/chaos/schema/aimock-client-death-envelope.v1.schema.json", `${JSON.stringify({ $schema: "http://json-schema.org/draft-07/schema#", title: "chaos.aimock-client-death-envelope/v1", ...deathObservation }, null, 2)}\n`);
