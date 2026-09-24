export type Schema = Record<string, unknown>;
export type SchemaMap = Record<string, Schema>;
export const c=(value:unknown):Schema=>({const:value});
export const en=(...values:unknown[]):Schema=>({enum:values});
export const nullable=(schema:Schema):Schema=>({anyOf:[schema,{type:"null"}]});
export const arr=(items:Schema,minItems=0):Schema=>({type:"array",items,minItems});
export const obj=(properties:SchemaMap):Schema=>({type:"object",additionalProperties:false,required:Object.keys(properties),properties});
export const one=(...schemas:Schema[]):Schema=>({oneOf:schemas});
export const ref=(name:string):Schema=>({$ref:`#/$defs/${name}`});
export const str=(pattern?:string,minLength=0,maxLength?:number):Schema=>({type:"string",...(pattern?{pattern}:{}),...(minLength?{minLength}:{}),...(maxLength===undefined?{}:{maxLength})});
export const integer=(minimum=0,maximum=Number.MAX_SAFE_INTEGER):Schema=>({type:"integer",minimum,maximum});
export const bool:Schema={type:"boolean"}; export const nul:Schema={type:"null"};
export const SHA=str("^[0-9a-f]{64}$",64,64); export const HEX32=SHA; export const U64=str("^(0|[1-9][0-9]*)$",1,20); export const PU64=str("^[1-9][0-9]*$",1,20);
export const ID=str("^[A-Za-z0-9][A-Za-z0-9._:-]{0,255}$",1,256); export const SCHEMA_ID=str("^[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}$",1,256); export const OPAQUE=str(undefined,1,512); export const B64=str("^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$");
export const POSINT=integer(1); export const NONNEG=integer(0); export const ATTEMPT=en(1,2); export const OP=en("ArmLatch","ReleaseLatch","AbortLatch");
export const JOURNAL=en("aimock-authority.v1.jsonl","aimock-episodes.v3.jsonl","aimock-commands.v3.jsonl","aimock-audit.v3.jsonl");
export const EPISODE=en("NoEpisode","Armed","Held","ReleaseAuthorized","AbortAuthorized","DeliveryStarted","Delivered","Aborted","Abandoned","DeliveryAmbiguous");
export const TERMINAL_STATE=en("Delivered","Aborted","Abandoned","DeliveryAmbiguous");
export const TERMINAL_CAUSE=en("ResponseFlushed","SignedAbortBeforeDelivery","UpstreamFailedBeforeDelivery","ClientLostBeforeDelivery","ServiceShutdownBeforeDelivery","CrashRecoveredBeforeDelivery","CrashRecoveredBeforeAbortTerminal","AuthorityRevokedBeforeDelivery","UpstreamFailedAfterDeliveryStarted","ClientLostAfterDeliveryStarted","ServiceShutdownAfterDeliveryStarted","CrashRecoveredAfterDeliveryStarted","AuthorityRevokedAfterDeliveryStarted");
export const RESPONSE_STATUS=integer(100,599); export const CONTENT_TYPE=str("^[a-z0-9][a-z0-9!#$&^_.+-]*/[a-z0-9][a-z0-9!#$&^_.+-]*$",3,127);
export const MAX_PRE_RECOVERY_EMBEDDED_INVENTORY_BYTES = 262_144;
export const MAX_PRE_RECOVERY_INVENTORY_CONTENT_SCAN_BYTES = 134_217_728;
export const AIMOCK_V3_DOMAIN_SEPARATIONS = [
  {
    id: "deathProof",
    value: "cortexkit-chaos-aimock-death-proof/v1",
    lengthEncoding: "U32BE",
  },
  {
    id: "providerRequest",
    value: "cortexkit-chaos-aimock-provider-request/v1",
    lengthEncoding: "U32BE",
  },
  {
    id: "handlerClosureProof",
    value: "cortexkit-chaos-aimock-handler-closure-proof/v1",
    lengthEncoding: "U32BE",
  },
  {
    id: "quiescenceEvidence",
    value: "cortexkit-chaos-aimock-quiescence-evidence/v1",
    lengthEncoding: "U32BE",
  },
  {
    id: "deliveryRequest",
    value: "cortexkit-chaos-aimock-delivery-request/v1",
    lengthEncoding: "U32BE",
  },
  {
    id: "requiredFsyncVector",
    value: "cortexkit-chaos-aimock-required-fsync-vector/v1",
    lengthEncoding: "U32BE",
  },
  {
    id: "historicalIntendedDisposition",
    value: "cortexkit-chaos-historical-intended-disposition/v1",
    lengthEncoding: "U64BE",
  },
  {
    id: "preRecoveryInventoryVector",
    value: "cortexkit-chaos-aimock-pre-recovery-inventory-vector/v1",
    lengthEncoding: "U64BE",
  },
  {
    id: "preRecoveryInventoryRoot",
    value: "cortexkit-chaos-aimock-pre-recovery-inventory-root/v1",
    lengthEncoding: "U64BE",
  },
  {
    id: "serviceShutdown",
    value: "cortexkit-chaos-aimock-service-shutdown/v1",
    lengthEncoding: "U32BE",
  },
] as const;
export const RECOVERY_KINDS = [
  "ReconcileOrphanTemporary",
  "RetainUnreferencedT0",
  "CompletePreparedT1",
  "AbandonPreparedCommand",
  "RepairCommandCommittedT2",
  "RepairAttestationStoredT3",
  "TerminalizePreDeliveryEpisode",
  "TerminalizeAuthorizedAbortCrash",
  "TerminalizeDeliveryAmbiguous",
  "CloseHandlerAttempt",
  "AppendEpisodeBoundary",
  "ReconcileIngressBody",
  "ReconcileIngressAuditReference",
  "ReconcileRejectedNonceBurn",
  "ReconcileAbandonedNonceReservation",
  "ReconcileIncompleteRecoveryArtifact",
  "ReconcileAuthorityPrerequisite",
] as const;
export const defs:SchemaMap={}; export const add=(name:string,schema:Schema):Schema=>(defs[name]=schema);
add("StoreFileIdentity",obj({device:U64,inode:U64}));
add("StoreAppendReceipt",obj({journalId:JOURNAL,fileIdentity:ref("StoreFileIdentity"),sequence:PU64,startOffset:U64,endOffset:U64,framedLength:U64,previousHeadDigest:SHA,payloadSha256:SHA,frameDigest:SHA,headDigest:SHA}));
add("StoreAppendPreview",obj({schemaVersion:c("chaos.aimock-store-append-preview/v1"),tag:c("StoreAppendPreview"),journalId:JOURNAL,fileIdentity:ref("StoreFileIdentity"),sequence:PU64,startOffset:U64,endOffset:U64,framedLength:U64,previousHeadDigest:SHA,payloadSha256:SHA,frameDigest:SHA,headDigest:SHA}));
add("JournalHeadBinding",obj({schemaVersion:c("chaos.aimock-journal-head-binding/v1"),tag:c("JournalHeadBinding"),journalId:JOURNAL,fileIdentity:ref("StoreFileIdentity"),sequence:U64,endOffset:U64,headDigest:SHA}));
add("PriorEpisodeCut",obj({schemaVersion:c("chaos.aimock-prior-episode-cut/v3"),tag:c("PriorEpisodeCut"),episodeState:EPISODE,storeAppendReceipt:nullable(ref("StoreAppendReceipt"))}));
add("CanonicalBytes",obj({schemaVersion:c("chaos.aimock-recovery-nested/v1"),tag:c("CanonicalBytes"),bytesBase64:B64,byteLength:U64,sha256:SHA}));
add("ContentIdentity",obj({schemaVersion:c("chaos.aimock-recovery-nested/v1"),tag:c("ContentIdentity"),contentSha256:SHA,byteLength:U64}));
add("FileMetadata",obj({schemaVersion:c("chaos.aimock-recovery-nested/v1"),tag:c("FileMetadata"),device:U64,inode:U64,size:U64,mtimeNs:U64,ctimeNs:U64,nlink:U64,blocks:U64,mode:U64,allocationUnit:U64}));
add("ObservedDirectoryIdentity",obj({schemaVersion:c("chaos.aimock-recovery-nested/v1"),tag:c("ObservedDirectoryIdentity"),directoryRole:en("AuthorityRoot","CommandBundleDirectory","IngressBodyDirectory","QuarantineDirectory"),device:U64,inode:U64,size:U64,mtimeNs:U64,ctimeNs:U64,nlink:U64,blocks:U64,mode:U64,allocationUnit:U64}));
add("ObservedFileIdentity",obj({schemaVersion:c("chaos.aimock-recovery-nested/v1"),tag:c("ObservedFileIdentity"),fileRole:en("CommandBundleTemporary","ImmutableCommandBundleT0","ImmutableIngressBody","QuarantineArtifact"),metadata:ref("FileMetadata"),contentIdentity:ref("ContentIdentity")}));
add("DirectoryEntryIdentity",obj({schemaVersion:c("chaos.aimock-recovery-nested/v1"),tag:c("DirectoryEntryIdentity"),directoryIdentity:ref("ObservedDirectoryIdentity"),entryName:str(undefined,1,255),fileIdentity:nullable(ref("ObservedFileIdentity"))}));
add("ContentDestinationIdentity",obj({schemaVersion:c("chaos.aimock-recovery-nested/v1"),tag:c("ContentDestinationIdentity"),directoryRole:en("CommandBundleDirectory","IngressBodyDirectory","QuarantineDirectory"),entry:ref("DirectoryEntryIdentity"),intendedFileRole:en("CommandBundleTemporary","ImmutableCommandBundleT0","ImmutableIngressBody","QuarantineArtifact"),contentIdentity:ref("ContentIdentity")}));
add("ResponseScriptIdentity",obj({schemaVersion:c("chaos.aimock-response-script-identity/v1"),tag:c("ResponseScriptIdentity"),responseScriptSha256:SHA,responseScriptByteLength:U64,responseContentType:CONTENT_TYPE,responseStatus:RESPONSE_STATUS}));
add("OpaqueNativeEvidence",obj({schemaVersion:c("chaos.aimock-lifecycle-nested/v1"),tag:c("OpaqueNativeEvidence"),producer:en("AuthoritySidecarNative","HostWitness","Runner","ExecutorAdmissionVerifier"),evidenceType:en("FcntlLockHeld","StoreMountObserved","ProcessDeathObserved","LockReleaseObserved","QuiescenceObserved","EadDecision","EadNativeEvidence","ActiveCampaignBytes","HostWitnessEnrollmentBytes"),bytesBase64:B64,byteLength:U64,sha256:SHA}));
add("LifecycleProcessIdentity",obj({hostPid:POSINT,hostStart:PU64,bootId:ID,executableSha256:SHA,podUid:ID,containerName:en("authority","bun","runner"),containerId:OPAQUE,containerStart:PU64,pidNamespaceIdentitySha256:SHA,containerNamespaceIdentitySha256:SHA,runAsUid:POSINT,runAsGid:POSINT}));
add("LifecycleScope",obj({campaignId:ID,scenarioId:ID,universe:NONNEG,activeMarkerDigest:SHA,admissionHeadDigest:SHA}));
add("LifecycleReceiverIdentity",obj({receiverRole:c("authority-sidecar"),receiverId:ID,receiverIncarnation:HEX32,enrollmentId:HEX32,receiverKeyId:ID,receiverSpkiSha256:SHA}));
add("LifecycleVolumeIdentity",obj({pvcUid:ID,volumeHandle:OPAQUE,volumeGeneration:PU64,volumeEnrollmentHeadDigest:SHA,rootGeneration:PU64,storageGeneration:nullable(PU64)}));
add("LifecycleValidity",obj({bootId:ID,notBefore:U64,expiresAt:U64}));
add("LifecycleHeadVector",obj({authorityReceipt:nullable(ref("StoreAppendReceipt")),authorityHead:ref("JournalHeadBinding"),episodesReceipt:nullable(ref("StoreAppendReceipt")),episodesHead:ref("JournalHeadBinding"),commandsReceipt:nullable(ref("StoreAppendReceipt")),commandsHead:ref("JournalHeadBinding"),auditReceipt:nullable(ref("StoreAppendReceipt")),auditHead:ref("JournalHeadBinding"),immutableBundleRoot:SHA,ingressBodyRoot:SHA,handlerClosureRoot:SHA,episodeBoundaryRoot:SHA}));
add("LifecyclePublicKeyRecord",obj({keyRole:en("campaign-ca","admission-signer","runner","host-witness"),keyId:ID,spkiSha256:SHA,spkiBase64:B64}));
add("HeldReceiverLockProof",obj({schemaVersion:c("chaos.aimock-lifecycle-nested/v1"),tag:c("HeldReceiverLockProof"),lockDevice:U64,lockInode:U64,ownerProcess:ref("LifecycleProcessIdentity"),acquiredAtBoottime:U64,lockMode:c("ExclusiveFcntl"),nativeEvidence:ref("OpaqueNativeEvidence")}));
add("StoreMountIdentity",obj({schemaVersion:c("chaos.aimock-lifecycle-nested/v1"),tag:c("StoreMountIdentity"),pvcUid:ID,volumeHandle:OPAQUE,mountDevice:U64,mountInode:U64,filesystemType:en("ext4","xfs"),rootDirectoryIdentity:ref("ObservedDirectoryIdentity"),hostWitnessEvidence:ref("OpaqueNativeEvidence")}));
add("VerifiedEadAdmissionBinding",obj({schemaVersion:c("chaos.aimock-recovery-nested/v1"),tag:c("VerifiedEadAdmissionBinding"),campaignId:ID,eadDecision:ref("OpaqueNativeEvidence"),eadDecisionSha256:SHA,admissionHeadSha256:SHA,durableHeadSha256:SHA,executorEpochAdmissionSha256:SHA,verifiedNativeEvidence:ref("OpaqueNativeEvidence"),verifiedNativeEvidenceSha256:SHA}));
add("BoundSignedArtifact",obj({schemaVersion:c("chaos.aimock-recovery-nested/v1"),tag:c("BoundSignedArtifact"),artifactKind:en("ReceiverEnrollment","ProcessActivation","FreshnessHead","ActivationRevocation"),artifactSchemaVersion:SCHEMA_ID,exactBytes:ref("CanonicalBytes"),artifactSha256:SHA,storeReceipt:ref("StoreAppendReceipt")}));
add("BoundReceiverSupersessionComponent",obj({schemaVersion:c("chaos.aimock-recovery-nested/v1"),tag:c("BoundReceiverSupersessionComponent"),supersessionBytes:ref("CanonicalBytes"),supersessionSha256:SHA,supersessionReceipt:ref("StoreAppendReceipt"),componentSelector:en("OldSidecarDeath","OldBunDeath","ReceiverLockRelease"),componentSha256:SHA}));
add("AuthorityCutIdentity",obj({schemaVersion:c("chaos.aimock-recovery-nested/v1"),tag:c("AuthorityCutIdentity"),receiverEnrollment:ref("BoundSignedArtifact"),processActivation:ref("BoundSignedArtifact"),freshnessHead:ref("BoundSignedArtifact"),admission:ref("VerifiedEadAdmissionBinding")}));
add("OldWriterEvidence",obj({schemaVersion:c("chaos.aimock-recovery-nested/v1"),tag:c("OldWriterEvidence"),processActivation:ref("BoundSignedArtifact"),activationRevocation:ref("BoundSignedArtifact"),oldSidecarDeath:ref("BoundReceiverSupersessionComponent"),oldBunDeath:ref("BoundReceiverSupersessionComponent"),receiverLockRelease:ref("BoundReceiverSupersessionComponent")}));
