import { createHash, createPrivateKey, createPublicKey, sign } from "node:crypto";

import { canonicalAuthorityJson, signedEnvelopePreimage, type SignedControlEnvelope } from "../src/chaos/schema.js";

const EPISODE_JOURNAL_ID = "aimock-episodes.v2.jsonl";
const fixtureUrl = new URL("../fixtures/chaos-wire/aimock-authority.v2.json", import.meta.url);
const fixture = await Bun.file(fixtureUrl).json() as Record<string, unknown>;
const keyIds = {
  controller: "controller-fixture",
  admission: "admission-fixture",
  witness: "witness-fixture",
  witnessOther: "witness-other",
  aimock: "aimock-fixture",
  other: "aimock-other",
} as const;
const seeds = { controller: 11, admission: 12, witness: 13, witnessOther: 16, aimock: 14, other: 15 } as const;
type KeyName = keyof typeof seeds;
const privateKeys = Object.fromEntries(Object.entries(seeds).map(([name, byte]) => [
  name,
  createPrivateKey({
    key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), Buffer.alloc(32, byte)]),
    format: "der",
    type: "pkcs8",
  }),
])) as Record<KeyName, ReturnType<typeof createPrivateKey>>;

const canonicalBytes = (value: unknown): Buffer => Buffer.from(canonicalAuthorityJson(value));
const digest = (bytes: Uint8Array): string => createHash("sha256").update(bytes).digest("hex");
const encode = (bytes: Uint8Array): string => Buffer.from(bytes).toString("base64");
const decode = (value: unknown): Buffer => Buffer.from(String(value), "base64");
const record = (value: unknown, label: string): Record<string, unknown> => {
  if (value === null || typeof value !== "object" || Array.isArray(value)) throw new Error(`${label} must be an object`);
  return value as Record<string, unknown>;
};
const decodeEnvelope = (bytes: Uint8Array): SignedControlEnvelope => JSON.parse(Buffer.from(bytes).toString("utf8")) as SignedControlEnvelope;
const decodePayload = (bytes: Uint8Array): Record<string, unknown> => {
  const envelope = decodeEnvelope(bytes);
  return record(JSON.parse(Buffer.from(envelope.payloadBase64, "base64").toString("utf8")), "signed payload");
};
const publicKeyBase64 = (name: KeyName): string => {
  const der = createPublicKey(privateKeys[name]).export({ format: "der", type: "spki" });
  return Buffer.from(der).subarray(-32).toString("base64");
};
const spkiSha256 = (name: KeyName): string => digest(createPublicKey(privateKeys[name]).export({ format: "der", type: "spki" }));

function signPayload(payloadType: SignedControlEnvelope["payloadType"], payload: unknown, keyName: KeyName): Buffer {
  const payloadBytes = canonicalBytes(payload);
  const envelope: SignedControlEnvelope = {
    schemaVersion: "chaos.signed-control-envelope/v2",
    protocolVersion: 2,
    payloadType,
    payloadBase64: encode(payloadBytes),
    payloadSha256: digest(payloadBytes),
    keyId: keyIds[keyName],
    signatureBase64: "",
  };
  envelope.signatureBase64 = sign(null, signedEnvelopePreimage(envelope, payloadBytes), privateKeys[keyName]).toString("base64");
  return canonicalBytes(envelope);
}

function preimageSha256(envelopeBytes: Uint8Array): string {
  const envelope = decodeEnvelope(envelopeBytes);
  return digest(signedEnvelopePreimage(envelope, Buffer.from(envelope.payloadBase64, "base64")));
}

function boundClient(index: number, clientBindingId = "broca-arm-binding-1"): Record<string, unknown> {
  const containerId = `containerd://${(index % 10).toString().repeat(64)}`;
  return {
    role: "broca",
    clientBindingId,
    clientIncarnation: index === 22 ? "broca-client-incarnation-22-😀-𝄞" : `broca-client-incarnation-${index}`,
    podUid: `stack-pod-uid-${index}`,
    canonicalContainerId: containerId,
    processIdentity: {
      pid: 4200 + index,
      startTicks: String(100_000 + index),
      executableDevice: "2049",
      executableInode: String(918_273_645 + index),
      executableSize: "1048576",
      executableSha256: (index % 2 === 0 ? "9" : "8").repeat(64),
      verifiedContainerId: containerId,
    },
  };
}

function armSpec(index: number): Record<string, unknown> {
  const matcherBytes = canonicalBytes({
    bodySha256: "4".repeat(64),
    headers: { "content-type": "application/json" },
    method: "POST",
    rawTarget: "/v1/chat/completions",
    "😀": "non-bmp-sorts-before-private-use-under-utf16",
    "\uE000": "private-use-sorts-after-surrogate-pair-under-utf16",
  });
  const responseScriptBytes = canonicalBytes({
    chunks: [{ bytesBase64: Buffer.from(`fixture-response-${index}`).toString("base64"), delayMs: 0 }],
    headers: { "content-type": "application/json" },
    status: 200,
  });
  return {
    matcherBytesBase64: encode(matcherBytes),
    matcherSha256: digest(matcherBytes),
    responseScriptBytesBase64: encode(responseScriptBytes),
    responseScriptSha256: digest(responseScriptBytes),
    boundClient: boundClient(index),
  };
}

interface ExistingGolden {
  name: string;
  operation: "ArmLatch" | "ReleaseLatch" | "AbortLatch";
  actionEnvelopeBase64: string;
  controlRequestBase64: string;
  witnessEnvelopeBase64: string;
  freshnessLeaseEnvelopeBase64: string;
  commandBundleBase64?: string;
  commandRecordBase64: string;
  persistedResultBase64: string;
  attestationEnvelopeBase64: string;
}

function regenerateGolden(golden: ExistingGolden, index: number): Record<string, unknown> {
  const oldActionBytes = decode(golden.actionEnvelopeBase64);
  const oldWitnessBytes = decode(golden.witnessEnvelopeBase64);
  const freshnessBytes = decode(golden.freshnessLeaseEnvelopeBase64);
  const resultBytes = decode(String(golden.persistedResultBase64));
  const action = decodePayload(oldActionBytes);
  const witness = decodePayload(oldWitnessBytes);
  const attestation = decodePayload(decode(golden.attestationEnvelopeBase64));
  const commandRecord = record(JSON.parse(decode(String(golden.commandRecordBase64)).toString("utf8")), "command record");
  const controlRequest = record(JSON.parse(decode(String(golden.controlRequestBase64)).toString("utf8")), "control request");
  const exactArmSpec = golden.operation === "ArmLatch" ? armSpec(index + 1) : null;
  if (golden.operation === "ReleaseLatch") {
    if (attemptOneDeathPriorJournal === undefined) attemptOneDeathPriorJournal = structuredClone(record(action.expectedPriorJournal, "attempt-1 pre-death position"));
    const advance = (prior: Record<string, unknown>, episodeState: string, frameDigit: string, headDigit: string): Record<string, unknown> => {
      const framedLength = 144;
      const startOffset = String(prior.endOffset);
      return {
        ...structuredClone(prior),
        sequence: Number(prior.sequence) + 1,
        startOffset,
        endOffset: String(BigInt(startOffset) + BigInt(framedLength)),
        framedLength,
        frameDigest: frameDigit.repeat(64),
        headDigest: headDigit.repeat(64),
        episodeState,
      };
    };
    const deathCommitted = advance(attemptOneDeathPriorJournal, "Held", "6", "7");
    const releaseCommitted = advance(deathCommitted, "ReleaseAuthorized", "8", "9");
    for (const holder of [action, witness, controlRequest]) holder.expectedPriorJournal = structuredClone(deathCommitted);
    commandRecord.priorJournal = structuredClone(deathCommitted);
    attestation.priorJournal = structuredClone(deathCommitted);
    commandRecord.committedJournal = structuredClone(releaseCommitted);
    attestation.committedJournal = structuredClone(releaseCommitted);
  }
  for (const position of [
    record(action.expectedPriorJournal, "action prior journal"),
    record(witness.expectedPriorJournal, "witness prior journal"),
    record(controlRequest.expectedPriorJournal, "control prior journal"),
    record(commandRecord.priorJournal, "command prior journal"),
    record(commandRecord.committedJournal, "command committed journal"),
    record(attestation.priorJournal, "attestation prior journal"),
    record(attestation.committedJournal, "attestation committed journal"),
  ]) position.journalId = EPISODE_JOURNAL_ID;
  const exactArmSpecSha256 = exactArmSpec === null ? null : digest(canonicalBytes(exactArmSpec));

  controlRequest.schemaVersion = "chaos.aimock-control-request/v2";
  controlRequest.armSpec = exactArmSpec;
  const controlBytes = canonicalBytes(controlRequest);

  witness.armSpecSha256 = exactArmSpecSha256;
  witness.boundClient = exactArmSpec === null ? null : exactArmSpec.boundClient;
  const witnessBytes = signPayload("aimock-witness", witness, "witness");
  const witnessEnvelope = decodeEnvelope(witnessBytes);

  const witnessIdentity = record(action.witness, "action witness identity");
  witnessIdentity.armSpecSha256 = exactArmSpecSha256;
  witnessIdentity.envelopeSha256 = digest(witnessBytes);
  witnessIdentity.payloadSha256 = witnessEnvelope.payloadSha256;
  action.controlRequestSha256 = digest(controlBytes);
  const actionBytes = signPayload("action-identity", action, "controller");
  const actionEnvelope = decodeEnvelope(actionBytes);

  const commandBundle = {
    schemaVersion: "chaos.aimock-command-bundle/v2",
    actionEnvelopeBase64: encode(actionBytes),
    actionEnvelopeSha256: digest(actionBytes),
    controlRequestBase64: encode(controlBytes),
    controlRequestSha256: digest(controlBytes),
    witnessEnvelopeBase64: encode(witnessBytes),
    witnessEnvelopeSha256: digest(witnessBytes),
    freshnessLeaseEnvelopeBase64: encode(freshnessBytes),
    freshnessLeaseEnvelopeSha256: digest(freshnessBytes),
    receiverResultBase64: encode(resultBytes),
    receiverResultSha256: digest(resultBytes),
    receiverDisposition: attestation.disposition,
    resultingState: attestation.resultingState,
    terminalCause: attestation.terminalCause,
    nonce: action.nonce,
    commandOrdinal: action.commandOrdinal,
    operation: action.operation,
    episode: action.episode,
  };
  const commandBundleBytes = canonicalBytes(commandBundle);

  commandRecord.schemaVersion = "chaos.aimock-command-record/v2";
  commandRecord.commandBundleSha256 = digest(commandBundleBytes);
  commandRecord.actionIdentitySha256 = actionEnvelope.payloadSha256;
  commandRecord.actionEnvelopeSha256 = digest(actionBytes);
  commandRecord.controlRequestSha256 = digest(controlBytes);
  commandRecord.witnessEnvelopeSha256 = digest(witnessBytes);
  const commandRecordBytes = canonicalBytes(commandRecord);

  attestation.actionIdentitySha256 = actionEnvelope.payloadSha256;
  attestation.actionEnvelopeSha256 = digest(actionBytes);
  attestation.controlRequestSha256 = digest(controlBytes);
  attestation.witnessEnvelopeSha256 = digest(witnessBytes);
  attestation.commandRecordSha256 = digest(commandRecordBytes);
  const attestationBytes = signPayload("receiver-attestation", attestation, "aimock");

  return {
    name: golden.name,
    operation: golden.operation,
    actionEnvelopeBase64: encode(actionBytes),
    controlRequestBase64: encode(controlBytes),
    witnessEnvelopeBase64: encode(witnessBytes),
    freshnessLeaseEnvelopeBase64: encode(freshnessBytes),
    commandBundleBase64: encode(commandBundleBytes),
    commandRecordBase64: encode(commandRecordBytes),
    persistedResultBase64: encode(resultBytes),
    attestationEnvelopeBase64: encode(attestationBytes),
    actionSigningPreimageSha256: preimageSha256(actionBytes),
    witnessSigningPreimageSha256: preimageSha256(witnessBytes),
    freshnessSigningPreimageSha256: preimageSha256(freshnessBytes),
    attestationSigningPreimageSha256: preimageSha256(attestationBytes),
  };
}

let attemptOneDeathPriorJournal: Record<string, unknown> | undefined = {
  journalId: EPISODE_JOURNAL_ID,
  fileIdentity: { device: "2049", inode: "918273645" },
  sequence: 100,
  startOffset: "10000",
  endOffset: "10128",
  framedLength: 128,
  frameDigest: "2222222222222222222222222222222222222222222222222222222222222228",
  headDigest: "3333333333333333333333333333333333333333333333333333333333333332",
  episodeState: "Held",
};
const existingGoldens = (fixture.goldens as ExistingGolden[]);
const goldens = existingGoldens.map(regenerateGolden);
const firstArmSpec = record(record(JSON.parse(decode(record(goldens[0], "first golden").controlRequestBase64).toString("utf8")), "first control request").armSpec, "first armSpec");

const mandatoryArmAdverse = [
  { name: "mandatory-arm-matcher-bytes-digest-drift", goldenIndex: 0, artifact: "controlRequest", path: "armSpec.matcherBytesBase64", replacement: "e30=", expectedParity: "rejected" },
  { name: "mandatory-arm-matcher-digest-drift", goldenIndex: 0, artifact: "controlRequest", path: "armSpec.matcherSha256", expectedParity: "rejected" },
  { name: "mandatory-arm-script-bytes-digest-drift", goldenIndex: 0, artifact: "controlRequest", path: "armSpec.responseScriptBytesBase64", replacement: "W10=", expectedParity: "rejected" },
  { name: "mandatory-arm-script-digest-drift", goldenIndex: 0, artifact: "controlRequest", path: "armSpec.responseScriptSha256", expectedParity: "rejected" },
  { name: "mandatory-control-request-total-size-cap", goldenIndex: 0, artifact: "oversizedControlRequest", expectedParity: "rejected" },
  { name: "mandatory-arm-matcher-size-cap", goldenIndex: 0, artifact: "oversizedMatcherBytes", expectedParity: "rejected" },
  { name: "mandatory-arm-bound-client-pid", goldenIndex: 0, artifact: "controlRequest", path: "armSpec.boundClient.processIdentity.pid", expectedParity: "rejected" },
  { name: "mandatory-arm-bound-client-pid-unsafe-integer", goldenIndex: 0, artifact: "controlRequest", path: "armSpec.boundClient.processIdentity.pid", replacement: 9007199254740992, expectedParity: "rejected" },
  { name: "mandatory-arm-bound-client-start", goldenIndex: 0, artifact: "controlRequest", path: "armSpec.boundClient.processIdentity.startTicks", expectedParity: "rejected" },
  { name: "mandatory-arm-bound-client-start-u64-overflow", goldenIndex: 0, artifact: "controlRequest", path: "armSpec.boundClient.processIdentity.startTicks", replacement: "18446744073709551616", expectedParity: "rejected" },
  { name: "mandatory-arm-bound-client-binding", goldenIndex: 0, artifact: "controlRequest", path: "armSpec.boundClient.clientBindingId", expectedParity: "rejected" },
  { name: "mandatory-arm-bound-client-executable", goldenIndex: 0, artifact: "controlRequest", path: "armSpec.boundClient.processIdentity.executableSha256", expectedParity: "rejected" },
  { name: "mandatory-arm-bound-client-container", goldenIndex: 0, artifact: "controlRequest", path: "armSpec.boundClient.canonicalContainerId", replacement: `containerd://${"f".repeat(64)}`, expectedParity: "rejected" },
  { name: "mandatory-arm-bound-client-pod", goldenIndex: 0, artifact: "controlRequest", path: "armSpec.boundClient.podUid", expectedParity: "rejected" },
  { name: "mandatory-arm-bound-client-incarnation", goldenIndex: 0, artifact: "controlRequest", path: "armSpec.boundClient.clientIncarnation", expectedParity: "rejected" },
  { name: "mandatory-arm-witness-spec-digest", goldenIndex: 0, artifact: "witnessPayload", path: "armSpecSha256", expectedParity: "rejected" },
  { name: "mandatory-arm-witness-client-pid", goldenIndex: 0, artifact: "witnessPayload", path: "boundClient.processIdentity.pid", expectedParity: "rejected" },
  { name: "mandatory-arm-null-spec", goldenIndex: 0, artifact: "nullArmSpec", expectedParity: "rejected" },
  { name: "mandatory-release-nonnull-spec", goldenIndex: 1, artifact: "controlRequest", path: "armSpec", replacement: firstArmSpec, expectedParity: "rejected" },
];

const mandatoryCommandChainAdverse: Array<Record<string, unknown>> = [
  { name: "mandatory-command-chain-bundle-action-bytes", goldenIndex: 0, artifact: "commandBundle", path: "actionEnvelopeBase64", replacement: "e30=", expectedParity: "rejected" },
  { name: "mandatory-command-chain-bundle-action-digest", goldenIndex: 0, artifact: "commandBundle", path: "actionEnvelopeSha256", expectedParity: "rejected" },
  { name: "mandatory-command-chain-bundle-control-bytes", goldenIndex: 0, artifact: "commandBundle", path: "controlRequestBase64", replacement: "e30=", expectedParity: "rejected" },
  { name: "mandatory-command-chain-bundle-control-digest", goldenIndex: 0, artifact: "commandBundle", path: "controlRequestSha256", expectedParity: "rejected" },
  { name: "mandatory-command-chain-bundle-witness-bytes", goldenIndex: 0, artifact: "commandBundle", path: "witnessEnvelopeBase64", replacement: "e30=", expectedParity: "rejected" },
  { name: "mandatory-command-chain-bundle-freshness-digest", goldenIndex: 0, artifact: "commandBundle", path: "freshnessLeaseEnvelopeSha256", expectedParity: "rejected" },
  { name: "mandatory-command-chain-bundle-result-bytes", goldenIndex: 0, artifact: "commandBundle", path: "receiverResultBase64", replacement: "e30=", expectedParity: "rejected" },
  { name: "mandatory-command-chain-bundle-result-digest", goldenIndex: 0, artifact: "commandBundle", path: "receiverResultSha256", expectedParity: "rejected" },
  { name: "mandatory-command-chain-bundle-self-digest", goldenIndex: 0, artifact: "commandBundle", path: "commandBundleSha256", replacement: "f".repeat(64), expectedParity: "rejected" },
  { name: "mandatory-command-chain-bundle-future-position", goldenIndex: 0, artifact: "commandBundle", path: "committedJournal", replacement: {}, expectedParity: "rejected" },
  { name: "mandatory-command-chain-v1-record", goldenIndex: 0, artifact: "v1CommandRecord", expectedParity: "rejected" },
  { name: "mandatory-command-chain-record-bundle-digest", goldenIndex: 0, artifact: "commandRecord", path: "commandBundleSha256", expectedParity: "rejected" },
  { name: "mandatory-command-chain-bundle-total-size-cap", goldenIndex: 0, artifact: "oversizedCommandBundle", expectedParity: "rejected" },
  { name: "mandatory-command-chain-wrong-journal-id", goldenIndex: 0, artifact: "actionPayload", path: "expectedPriorJournal.journalId", replacement: "caller-label.jsonl", expectedParity: "rejected" },
  { name: "mandatory-command-chain-wrong-t1-position", goldenIndex: 0, artifact: "commandRecord", path: "committedJournal.headDigest", expectedParity: "rejected" },
];

function replaceRawNumber(bytes: Buffer, field: string, lexeme: string): Buffer {
  const text = bytes.toString("utf8");
  const pattern = new RegExp(`(\"${field}\":)-?(?:0|[1-9][0-9]*)`);
  if (!pattern.test(text)) throw new Error(`fixture number field ${field} is absent`);
  return Buffer.from(text.replace(pattern, `$1${lexeme}`));
}

function rawNumberMutationBytes(artifact: string, lexeme: string): Buffer {
  const golden = record(goldens[0], "Arm golden");
  if (artifact === "rawNumberControl") return replaceRawNumber(decode(String(golden.controlRequestBase64)), "commandOrdinal", lexeme);
  if (artifact === "rawNumberBundle") return replaceRawNumber(decode(String(golden.commandBundleBase64)), "commandOrdinal", lexeme);
  if (artifact === "rawNumberCommandRecord") return replaceRawNumber(decode(String(golden.commandRecordBase64)), "commandOrdinal", lexeme);
  if (artifact === "rawNumberPersistedResult") return replaceRawNumber(decode(String(golden.persistedResultBase64)), "episode", lexeme);
  const control = record(JSON.parse(decode(String(golden.controlRequestBase64)).toString("utf8")), "Arm control");
  const spec = record(control.armSpec, "Arm spec");
  const base64Field = artifact === "rawNumberMatcher" ? "matcherBytesBase64" : "responseScriptBytesBase64";
  const digestField = artifact === "rawNumberMatcher" ? "matcherSha256" : "responseScriptSha256";
  const embedded = decode(String(spec[base64Field]));
  const raw = artifact === "rawNumberMatcher"
    ? Buffer.from(`${embedded.toString("utf8").slice(0, -1)},\"numberProbe\":${lexeme}}`)
    : replaceRawNumber(embedded, "delayMs", lexeme);
  spec[base64Field] = encode(raw);
  spec[digestField] = digest(raw);
  return canonicalBytes(control);
}

const malformedU64Decimals = ["-1", "+1", "01", " 1", "18446744073709551616"];
const journalU64Paths = [
  "expectedPriorJournal.fileIdentity.device",
  "expectedPriorJournal.fileIdentity.inode",
  "expectedPriorJournal.startOffset",
  "expectedPriorJournal.endOffset",
];
for (const [formIndex, replacement] of malformedU64Decimals.entries()) {
  for (const path of journalU64Paths) {
    mandatoryCommandChainAdverse.push({
      name: `mandatory-position-u64-${path.replaceAll(".", "-")}-${formIndex}`,
      goldenIndex: 1,
      artifact: "actionPayload",
      path,
      replacement,
      expectedParity: "rejected",
    });
  }
}

const rawNumberLexemes = ["0.0", "1e0", "-0", "9007199254740992", "9007199254740993", "-9007199254740992"];
const rawNumberArtifacts = ["rawNumberMatcher", "rawNumberResponseScript", "rawNumberControl", "rawNumberBundle", "rawNumberCommandRecord", "rawNumberPersistedResult"];
for (const [lexemeIndex, lexeme] of rawNumberLexemes.entries()) {
  for (const artifact of rawNumberArtifacts) {
    mandatoryCommandChainAdverse.push({
      name: `mandatory-embedded-number-${artifact}-${lexemeIndex}`,
      goldenIndex: 0,
      artifact,
      replacement: lexeme,
      mutatedSha256: digest(rawNumberMutationBytes(artifact, lexeme)),
      expectedParity: "rejected",
    });
  }
}

interface ClientDeathFixture {
  name: string;
  priorState: "Armed" | "Held" | "ReleaseAuthorized" | "DeliveryStarted";
  deathEnvelopeBase64: string;
  freshnessLeaseEnvelopeBase64: string;
  deathProofBase64: string;
  deathSigningPreimageSha256: string;
}

function clientDeathFixture(name: string, state: "Armed" | "Held" | "ReleaseAuthorized" | "DeliveryStarted", attemptOrdinal: number): ClientDeathFixture {
  const command = record(goldens[state === "Armed" ? 0 : 1], "death source golden");
  const action = decodePayload(decode(command.actionEnvelopeBase64));
  const freshnessBytes = decode(command.freshnessLeaseEnvelopeBase64);
  const expectedPriorJournal = state === "Armed"
    ? structuredClone(record(decodePayload(decode(command.attestationEnvelopeBase64)).committedJournal, "Arm committed journal"))
    : state === "Held"
      ? structuredClone(record(attemptOneDeathPriorJournal, "attempt-1 pre-death position"))
      : state === "ReleaseAuthorized"
        ? structuredClone(record(decodePayload(decode(command.attestationEnvelopeBase64)).committedJournal, "ReleaseAuthorized journal"))
        : structuredClone(record(action.expectedPriorJournal, "release prior journal"));
  expectedPriorJournal.episodeState = state;
  if (state === "DeliveryStarted") {
    expectedPriorJournal.sequence = 102;
    expectedPriorJournal.startOffset = "10272";
    expectedPriorJournal.endOffset = "10416";
    expectedPriorJournal.framedLength = 144;
    expectedPriorJournal.frameDigest = "4".repeat(64);
    expectedPriorJournal.headDigest = "5".repeat(64);
  }
  const client = state === "Armed"
    ? structuredClone(record(firstArmSpec.boundClient, "Arm-bound client"))
    : boundClient(state === "Held" || state === "ReleaseAuthorized" ? 21 : 22);
  const attemptIdentity = state === "Armed" ? null : `provider-attempt-${attemptOrdinal}`;
  const handlerIdentity = state === "Armed" ? null : `held-handler-${attemptOrdinal}`;
  const providerRequestIdentitySha256 = state === "Armed" ? null : action.providerRequestIdentitySha256;
  const deathOutcome = state === "DeliveryStarted" ? "zombie" : "gone";
  const proof = {
    schemaVersion: "chaos.aimock-client-death-proof/v1",
    campaignId: action.campaignId,
    scenarioId: action.scenarioId,
    universe: action.universe,
    phaseAdmission: action.phaseAdmission,
    generations: action.generations,
    executorFence: action.executorFence,
    actionId: action.actionId,
    episode: action.episode,
    expectedPriorJournal,
    deathOutcome,
    attemptOrdinal,
    attemptIdentity,
    handlerIdentity,
    providerRequestIdentitySha256,
    boundClient: client,
    freshness: action.freshness,
    expectedReceiver: action.expectedReceiver,
  };
  const proofBytes = canonicalBytes(proof);
  const actionWitness = record(action.witness, "action witness");
  const payload = {
    schemaVersion: "chaos.aimock-client-death/v1",
    campaignId: action.campaignId,
    scenarioId: action.scenarioId,
    universe: action.universe,
    phaseAdmission: action.phaseAdmission,
    generations: action.generations,
    executorFence: action.executorFence,
    actionId: action.actionId,
    episode: action.episode,
    expectedPriorJournal,
    attemptOrdinal,
    attemptIdentity,
    handlerIdentity,
    providerRequestIdentitySha256,
    boundClient: client,
    deathOutcome,
    deathProofBase64: encode(proofBytes),
    deathProofSha256: digest(proofBytes),
    witnessSigner: {
      signerId: actionWitness.signerId,
      keyId: keyIds.witness,
      signerSpkiSha256: spkiSha256("witness"),
      enrollmentId: actionWitness.enrollmentId,
      incarnation: actionWitness.incarnation,
      validityEpoch: actionWitness.validityEpoch,
    },
    freshness: action.freshness,
    expectedReceiver: action.expectedReceiver,
  };
  const deathBytes = signPayload("aimock-client-death", payload, "witness");
  return {
    name,
    priorState: state,
    deathEnvelopeBase64: encode(deathBytes),
    freshnessLeaseEnvelopeBase64: encode(freshnessBytes),
    deathProofBase64: encode(proofBytes),
    deathSigningPreimageSha256: preimageSha256(deathBytes),
  };
}

const clientDeaths = [
  clientDeathFixture("armed-before-attempt", "Armed", 0),
  clientDeathFixture("held-attempt-1", "Held", 1),
  clientDeathFixture("delivery-started-attempt", "DeliveryStarted", 2),
  clientDeathFixture("release-authorized-attempt-1", "ReleaseAuthorized", 1),
];

interface ClientReplacementFixture {
  name: string;
  replacementEnvelopeBase64: string;
  oldClientDeathEnvelopeBase64: string;
  oldClientDeathFreshnessLeaseEnvelopeBase64: string;
  freshnessLeaseEnvelopeBase64: string;
  replacementSigningPreimageSha256: string;
}

function clientReplacementFixture(chronology: "death-before-release" | "death-after-release"): ClientReplacementFixture {
  const release = record(goldens[1], "release golden");
  const action = decodePayload(decode(release.actionEnvelopeBase64));
  const releaseAttestation = decodePayload(decode(release.attestationEnvelopeBase64));
  const oldDeath = clientDeaths[chronology === "death-before-release" ? 1 : 3]!;
  const oldDeathBytes = decode(oldDeath.deathEnvelopeBase64);
  const oldDeathPayload = decodePayload(oldDeathBytes);
  const oldDeathExpectedPrior = structuredClone(record(oldDeathPayload.expectedPriorJournal, "old death expected prior"));
  const oldDeathCommittedJournal = chronology === "death-before-release"
    ? structuredClone(record(action.expectedPriorJournal, "Held death committed journal"))
    : {
        ...structuredClone(oldDeathExpectedPrior),
        sequence: Number(oldDeathExpectedPrior.sequence) + 1,
        startOffset: String(oldDeathExpectedPrior.endOffset),
        endOffset: String(BigInt(String(oldDeathExpectedPrior.endOffset)) + 144n),
        framedLength: 144,
        frameDigest: "a".repeat(64),
        headDigest: "b".repeat(64),
        episodeState: "ReleaseAuthorized",
      };
  const expectedPriorJournal = chronology === "death-before-release"
    ? structuredClone(record(releaseAttestation.committedJournal, "post-death ReleaseAuthorized journal"))
    : structuredClone(oldDeathCommittedJournal);
  const oldBoundClient = structuredClone(record(oldDeathPayload.boundClient, "old bound client"));
  const newBoundClient = boundClient(22, String(oldBoundClient.clientBindingId));
  const actionWitness = record(action.witness, "action witness");
  const payload = {
    schemaVersion: "chaos.aimock-client-replacement/v1",
    campaignId: action.campaignId,
    scenarioId: action.scenarioId,
    universe: action.universe,
    phaseAdmission: action.phaseAdmission,
    generations: action.generations,
    executorFence: action.executorFence,
    actionId: action.actionId,
    episode: action.episode,
    expectedPriorJournal,
    providerRequestIdentitySha256: action.providerRequestIdentitySha256,
    oldAttemptOrdinal: 1,
    oldAttemptIdentity: oldDeathPayload.attemptIdentity,
    oldHandlerIdentity: oldDeathPayload.handlerIdentity,
    oldBoundClient,
    oldClientDeathEnvelopeSha256: digest(oldDeathBytes),
    oldClientDeathProofSha256: oldDeathPayload.deathProofSha256,
    oldDeathCommittedJournal,
    clientBindingId: oldBoundClient.clientBindingId,
    replacementAttemptOrdinal: 2,
    newAttemptIdentity: "provider-attempt-2",
    newHandlerIdentity: "held-handler-2",
    newBoundClient,
    witnessSigner: {
      signerId: actionWitness.signerId,
      keyId: keyIds.witness,
      signerSpkiSha256: spkiSha256("witness"),
      enrollmentId: actionWitness.enrollmentId,
      incarnation: actionWitness.incarnation,
      validityEpoch: actionWitness.validityEpoch,
    },
    freshness: action.freshness,
    expectedReceiver: action.expectedReceiver,
  };
  const replacementBytes = signPayload("aimock-client-replacement", payload, "witness");
  return {
    name: chronology,
    replacementEnvelopeBase64: encode(replacementBytes),
    oldClientDeathEnvelopeBase64: oldDeath.deathEnvelopeBase64,
    oldClientDeathFreshnessLeaseEnvelopeBase64: oldDeath.freshnessLeaseEnvelopeBase64,
    freshnessLeaseEnvelopeBase64: String(release.freshnessLeaseEnvelopeBase64),
    replacementSigningPreimageSha256: preimageSha256(replacementBytes),
  };
}

const clientReplacements = [
  clientReplacementFixture("death-before-release"),
  clientReplacementFixture("death-after-release"),
];
const firstReplacementPayload = decodePayload(decode(clientReplacements[0]!.replacementEnvelopeBase64));
const secondReplacementPayload = decodePayload(decode(clientReplacements[1]!.replacementEnvelopeBase64));

interface GeneratedAdverse {
  name: string;
  goldenIndex: number;
  artifact: string;
  path?: string;
  replacement?: unknown;
  mutatedSha256?: string;
  expectedParity: "accepted" | "rejected";
}

const deathAdverse: GeneratedAdverse[] = [
  ["campaign", "campaignId"],
  ["scenario", "scenarioId"],
  ["universe", "universe"],
  ["action", "actionId"],
  ["episode", "episode"],
  ["prior-position", "expectedPriorJournal.headDigest"],
  ["prior-state", "expectedPriorJournal.episodeState"],
  ["attempt-ordinal", "attemptOrdinal"],
  ["attempt-identity", "attemptIdentity"],
  ["handler-identity", "handlerIdentity"],
  ["provider-digest", "providerRequestIdentitySha256"],
  ["bound-client-binding", "boundClient.clientBindingId"],
  ["bound-client-pid", "boundClient.processIdentity.pid"],
  ["bound-client-start", "boundClient.processIdentity.startTicks"],
  ["bound-client-executable-device", "boundClient.processIdentity.executableDevice"],
  ["bound-client-executable-inode", "boundClient.processIdentity.executableInode"],
  ["bound-client-executable-size", "boundClient.processIdentity.executableSize"],
  ["bound-client-executable-hash", "boundClient.processIdentity.executableSha256"],
  ["bound-client-container", "boundClient.canonicalContainerId"],
  ["bound-client-process-container", "boundClient.processIdentity.verifiedContainerId"],
  ["bound-client-pod", "boundClient.podUid"],
  ["bound-client-incarnation", "boundClient.clientIncarnation"],
  ["death-outcome", "deathOutcome"],
  ["death-proof-digest", "deathProofSha256"],
  ["freshness-head-id", "freshness.headId"],
  ["freshness-head", "freshness.headSha256"],
  ["freshness-lease-id", "freshness.leaseId"],
  ["freshness-lease-envelope", "freshness.leaseEnvelopeSha256"],
  ["freshness-position", "freshness.persistedHeadPosition.headDigest"],
  ["witness-signer", "witnessSigner.signerId"],
  ["witness-enrollment", "witnessSigner.enrollmentId"],
  ["witness-epoch", "witnessSigner.validityEpoch"],
  ["witness-key", "witnessSigner.keyId"],
  ["witness-spki", "witnessSigner.signerSpkiSha256"],
  ["witness-incarnation", "witnessSigner.incarnation"],
  ["receiver-id", "expectedReceiver.id"],
  ["receiver", "expectedReceiver.incarnation"],
  ["receiver-key", "expectedReceiver.keyId"],
  ["receiver-spki", "expectedReceiver.spkiSha256"],
  ["fence-term", "executorFence.executorTerm"],
  ["fence", "executorFence.fenceSha256"],
  ["root-generation", "generations.rootGeneration"],
  ["storage-generation", "generations.storageGeneration"],
  ["generation", "generations.receiverGeneration"],
  ["revocation", "generations.revocationEpoch"],
] .map(([name, path]) => ({ name: `mandatory-client-death-${name}`, goldenIndex: 0, artifact: "deathPayload", path, expectedParity: "rejected" }));
deathAdverse.push(
  { name: "mandatory-client-death-forbidden-executable-path", goldenIndex: 0, artifact: "deathPayload", path: "boundClient.processIdentity.executable", replacement: "/non-authoritative/path", expectedParity: "rejected" },
  { name: "mandatory-client-death-armed-nonzero-attempt", goldenIndex: 0, artifact: "deathPayload", path: "attemptOrdinal", replacement: 1, expectedParity: "rejected" },
  { name: "mandatory-client-death-armed-attempt-identity", goldenIndex: 0, artifact: "deathPayload", path: "attemptIdentity", replacement: "forbidden-attempt", expectedParity: "rejected" },
  { name: "mandatory-client-death-armed-handler-identity", goldenIndex: 0, artifact: "deathPayload", path: "handlerIdentity", replacement: "forbidden-handler", expectedParity: "rejected" },
  { name: "mandatory-client-death-armed-provider", goldenIndex: 0, artifact: "deathPayload", path: "providerRequestIdentitySha256", replacement: "f".repeat(64), expectedParity: "rejected" },
  { name: "mandatory-client-death-held-zero-attempt", goldenIndex: 1, artifact: "deathPayload", path: "attemptOrdinal", replacement: 0, expectedParity: "rejected" },
  { name: "mandatory-client-death-held-null-attempt", goldenIndex: 1, artifact: "deathPayload", path: "attemptIdentity", replacement: null, expectedParity: "rejected" },
  { name: "mandatory-client-death-held-null-handler", goldenIndex: 1, artifact: "deathPayload", path: "handlerIdentity", replacement: null, expectedParity: "rejected" },
  { name: "mandatory-client-death-held-null-provider", goldenIndex: 1, artifact: "deathPayload", path: "providerRequestIdentitySha256", replacement: null, expectedParity: "rejected" },
  { name: "mandatory-client-death-proof-bytes", goldenIndex: 0, artifact: "deathProofBytes", expectedParity: "rejected" },
  { name: "mandatory-client-death-size-cap", goldenIndex: 0, artifact: "oversizedDeathProof", expectedParity: "rejected" },
  { name: "mandatory-client-death-wrong-role", goldenIndex: 0, artifact: "wrongDeathSigner", expectedParity: "rejected" },
  { name: "mandatory-client-death-wrapper", goldenIndex: 0, artifact: "deathWrapper", expectedParity: "rejected" },
  { name: "mandatory-client-death-missing-attempt", goldenIndex: 0, artifact: "removeDeathPayload", path: "attemptIdentity", expectedParity: "rejected" },
  { name: "mandatory-client-death-unknown-field", goldenIndex: 0, artifact: "deathPayload", path: "unknownAuthority", replacement: "forbidden", expectedParity: "rejected" },
  { name: "mandatory-client-death-null-provider", goldenIndex: 1, artifact: "nullDeathProvider", expectedParity: "rejected" },
);

for (const [lexemeIndex, lexeme] of rawNumberLexemes.entries()) {
  deathAdverse.push({
    name: `mandatory-client-death-proof-number-${lexemeIndex}`,
    goldenIndex: 0,
    artifact: "rawNumberDeathProof",
    replacement: lexeme,
    mutatedSha256: digest(replaceRawNumber(decode(clientDeaths[0]!.deathProofBase64), "attemptOrdinal", lexeme)),
    expectedParity: "rejected",
  });
}

const replacementAdverse: GeneratedAdverse[] = [
  ["binding-id", "clientBindingId"],
  ["old-death-envelope", "oldClientDeathEnvelopeSha256"],
  ["old-death-proof", "oldClientDeathProofSha256"],
  ["old-process", "oldBoundClient.processIdentity.pid"],
  ["old-incarnation", "oldBoundClient.clientIncarnation"],
  ["new-process", "newBoundClient.processIdentity.pid"],
  ["new-incarnation", "newBoundClient.clientIncarnation"],
  ["old-attempt", "oldAttemptIdentity"],
  ["old-handler", "oldHandlerIdentity"],
  ["new-attempt", "newAttemptIdentity"],
  ["new-handler", "newHandlerIdentity"],
  ["prior-position", "expectedPriorJournal.headDigest"],
  ["prior-state", "expectedPriorJournal.episodeState"],
  ["provider", "providerRequestIdentitySha256"],
  ["freshness-head", "freshness.headSha256"],
  ["freshness-position", "freshness.persistedHeadPosition.headDigest"],
  ["witness-enrollment", "witnessSigner.enrollmentId"],
  ["witness-key", "witnessSigner.keyId"],
  ["witness-spki", "witnessSigner.signerSpkiSha256"],
  ["witness-incarnation", "witnessSigner.incarnation"],
  ["witness-epoch", "witnessSigner.validityEpoch"],
  ["receiver", "expectedReceiver.incarnation"],
  ["receiver-key", "expectedReceiver.keyId"],
  ["fence", "executorFence.fenceSha256"],
  ["generation", "generations.receiverGeneration"],
  ["revocation", "generations.revocationEpoch"],
].map(([name, path]) => ({ name: `mandatory-client-replacement-${name}`, goldenIndex: 0, artifact: "replacementPayload", path, expectedParity: "rejected" }));
for (const [lexemeIndex, lexeme] of rawNumberLexemes.entries()) {
  replacementAdverse.push({
    name: `mandatory-client-replacement-linked-proof-number-${lexemeIndex}`,
    goldenIndex: 0,
    artifact: "rawNumberLinkedDeathProof",
    replacement: lexeme,
    mutatedSha256: digest(replaceRawNumber(decode(clientDeaths[1]!.deathProofBase64), "attemptOrdinal", lexeme)),
    expectedParity: "rejected",
  });
}

for (const vector of replacementAdverse) {
  if ([
    "mandatory-client-replacement-new-process",
    "mandatory-client-replacement-new-incarnation",
    "mandatory-client-replacement-new-attempt",
    "mandatory-client-replacement-new-handler",
    "mandatory-client-replacement-prior-position",
  ].includes(vector.name)) vector.artifact = "replacementPayloadUnsignedMutation";
}
replacementAdverse.push(
  { name: "mandatory-client-replacement-before-death-sequence-gap", goldenIndex: 0, artifact: "replacementPayload", path: "oldDeathCommittedJournal.sequence", expectedParity: "rejected" },
  { name: "mandatory-client-replacement-before-death-offset-gap", goldenIndex: 0, artifact: "replacementPayload", path: "oldDeathCommittedJournal.startOffset", expectedParity: "rejected" },
  { name: "mandatory-client-replacement-before-death-wrong-end", goldenIndex: 0, artifact: "replacementPayload", path: "oldDeathCommittedJournal.endOffset", expectedParity: "rejected" },
  { name: "mandatory-client-replacement-before-death-wrong-state", goldenIndex: 0, artifact: "replacementPayload", path: "oldDeathCommittedJournal.episodeState", replacement: "ReleaseAuthorized", expectedParity: "rejected" },
  { name: "mandatory-client-replacement-before-preappend-substitution", goldenIndex: 0, artifact: "replacementPayload", path: "oldDeathCommittedJournal", replacement: record(decodePayload(decode(clientReplacements[0]!.oldClientDeathEnvelopeBase64)).expectedPriorJournal, "before-release death prior"), expectedParity: "rejected" },
  { name: "mandatory-client-replacement-before-held-without-release", goldenIndex: 0, artifact: "replacementPayload", path: "expectedPriorJournal", replacement: record(firstReplacementPayload.oldDeathCommittedJournal, "Held death committed"), expectedParity: "rejected" },
  { name: "mandatory-client-replacement-before-swapped-committed", goldenIndex: 0, artifact: "replacementPayload", path: "oldDeathCommittedJournal", replacement: record(firstReplacementPayload.expectedPriorJournal, "ReleaseAuthorized current cut"), expectedParity: "rejected" },
  { name: "mandatory-client-replacement-after-preappend-substitution", goldenIndex: 1, artifact: "replacementPayload", path: "oldDeathCommittedJournal", replacement: record(decodePayload(decode(clientReplacements[1]!.oldClientDeathEnvelopeBase64)).expectedPriorJournal, "after-release death prior"), expectedParity: "rejected" },
  { name: "mandatory-client-replacement-after-extra-release-gap", goldenIndex: 1, artifact: "replacementPayload", path: "expectedPriorJournal.sequence", expectedParity: "rejected" },
  { name: "mandatory-client-replacement-after-wrong-current-cut", goldenIndex: 1, artifact: "replacementPayload", path: "expectedPriorJournal.headDigest", expectedParity: "rejected" },
  { name: "mandatory-client-replacement-new-incarnation-reused", goldenIndex: 0, artifact: "replacementPayload", path: "newBoundClient.clientIncarnation", replacement: record(firstReplacementPayload.oldBoundClient, "old client").clientIncarnation, expectedParity: "rejected" },
  { name: "mandatory-client-replacement-new-process-reused", goldenIndex: 0, artifact: "replacementPayload", path: "newBoundClient.processIdentity", replacement: record(record(firstReplacementPayload.oldBoundClient, "old client").processIdentity, "old process"), expectedParity: "rejected" },
  { name: "mandatory-client-replacement-nonce", goldenIndex: 0, artifact: "replacementPayload", path: "nonce", replacement: "forbidden", expectedParity: "rejected" },
  { name: "mandatory-client-replacement-command-ordinal", goldenIndex: 0, artifact: "replacementPayload", path: "commandOrdinal", replacement: 1, expectedParity: "rejected" },
);

const keyring = record(fixture.keyring, "fixture keyring");
const firstAction = decodePayload(decode(record(goldens[0], "first golden").actionEnvelopeBase64));
const firstWitness = record(firstAction.witness, "first action witness");
const witnessKey = record(keyring[keyIds.witness], "witness key");
witnessKey.witnessId = firstWitness.signerId;
witnessKey.witnessEnrollmentId = firstWitness.enrollmentId;
witnessKey.witnessIncarnation = firstWitness.incarnation;
witnessKey.witnessValidityEpoch = firstWitness.validityEpoch;
keyring[keyIds.witnessOther] = {
  role: "host-witness",
  publicKeyBase64: publicKeyBase64("witnessOther"),
  witnessId: "host-witness-other",
  witnessEnrollmentId: "host-enrollment-other",
  witnessIncarnation: "host-witness-incarnation-other",
  witnessValidityEpoch: 18,
};

const priorAdverse = (fixture.adverse as Array<Record<string, unknown>>).filter((vector) => {
  const name = String(vector.name);
  return !name.startsWith("mandatory-arm-") && !name.startsWith("mandatory-command-chain-") && !name.startsWith("mandatory-embedded-number-") && !name.startsWith("mandatory-position-u64-") && name !== "mandatory-release-nonnull-spec" && name !== "mandatory-control-request-total-size-cap";
});
const utf16OrderingBytes = canonicalBytes({ "\uE000": 1, "😀": 2 });
const embeddedStringVectors = [
  { name: "lone-high-surrogate", bytes: Buffer.from(String.raw`{"value":"\uD800"}`), expected: "rejected", errorKind: "high" },
  { name: "lone-low-surrogate", bytes: Buffer.from(String.raw`{"value":"\uDC00"}`), expected: "rejected", errorKind: "low" },
  { name: "broken-surrogate-pair", bytes: Buffer.from(String.raw`{"value":"\uD800\u0041"}`), expected: "rejected", errorKind: "high" },
  { name: "valid-surrogate-pair", bytes: Buffer.from(String.raw`{"value":"\uD83D\uDE00"}`), expected: "accepted", errorKind: null },
  { name: "escaped-surrogate-literal", bytes: Buffer.from(String.raw`{"value":"\\uD800"}`), expected: "accepted", errorKind: null },
].map(({ bytes, ...vector }) => ({ ...vector, bytesBase64: encode(bytes), sha256: digest(bytes) }));
const output = {
  schemaVersion: "chaos.aimock-authority-corpus/v7",
  keyring,
  goldens,
  adverse: [...priorAdverse, ...mandatoryArmAdverse, ...mandatoryCommandChainAdverse],
  clientDeaths,
  clientDeathAdverse: deathAdverse,
  clientReplacements,
  clientReplacementAdverse: replacementAdverse,
  embeddedStringVectors,
  embeddedCanonicalVectors: [{
    name: "utf16-non-bmp-key-order",
    bytesBase64: encode(utf16OrderingBytes),
    sha256: digest(utf16OrderingBytes),
    expected: "accepted",
  }],
};
await Bun.write(fixtureUrl, `${JSON.stringify(output, null, 2)}\n`);
console.log(`wrote ${goldens.length} latch goldens, ${output.adverse.length} latch adverse, ${clientDeaths.length} death goldens/${deathAdverse.length} adverse, and ${clientReplacements.length} replacement goldens/${replacementAdverse.length} adverse`);
