export type EncodedFieldKind="canonical"|"dynamic-canonical"|"raw"|"signature"|"opaque"|"public-key";
export interface EncodedFieldClassification{readonly kind:EncodedFieldKind;readonly expectedSchema?:string;readonly selectorField?:string;readonly maximumDecodedBytes?:number;readonly producer?:string;readonly evidenceTypeField?:string;}
const KiB=1024,MiB=1024*KiB;
const exact:Readonly<Record<string,string>>={
 actionIdentityBase64:"chaos.action-identity/v3",actionIdentityBytesBase64:"chaos.action-identity/v3",actionEnvelopeBase64:"chaos.signed-control-envelope/v3",actionEnvelopeBytesBase64:"chaos.signed-control-envelope/v3",controlRequestBase64:"chaos.aimock-control-request/v3",controlRequestBytesBase64:"chaos.aimock-control-request/v3",witnessEnvelopeBase64:"chaos.signed-control-envelope/v3",witnessEnvelopeBytesBase64:"chaos.signed-control-envelope/v3",freshnessLeaseEnvelopeBase64:"chaos.signed-control-envelope/v3",freshnessLeaseEnvelopeBytesBase64:"chaos.signed-control-envelope/v3",commandBundleBase64:"chaos.aimock-command-bundle/v3",rejectedCommandBundleBase64:"chaos.aimock-command-bundle/v3",plannedT1PayloadBytesBase64:"chaos.aimock-command-applied/v3",acceptControlCommandRequestBytesBase64:"chaos.aimock-accept-control-command/v1",commandRecordBase64:"chaos.aimock-command-record/v3",receiverAttestationBase64:"chaos.aimock-receiver-attestation/v3",deathEnvelopeBytesBase64:"chaos.aimock-client-death-envelope-signed/v1",attempt1DeathEnvelopeBytesBase64:"chaos.aimock-client-death-envelope-signed/v1",aimockDeathProofBytesBase64:"chaos.aimock-death-proof/v1",attempt1DeathProofBytesBase64:"chaos.aimock-death-proof/v1",resultBytesBase64:"chaos.aimock-receipt-free-command-result/v1",rejectionResultBytesBase64:"chaos.aimock-receipt-free-command-result/v1",abandonmentResultBytesBase64:"chaos.aimock-receipt-free-command-result/v1"
};
const dynamic:Readonly<Record<string,string>>={payloadBase64:"innerPayloadSchemaVersion",payloadBytesBase64:"payloadSchemaVersion",priorPayloadBytesBase64:"priorState"};
const rawCaps:Readonly<Record<string,number>>={bytesBase64:16*MiB,matcherBytesBase64:128*KiB,valueBytesBase64:MiB,responseScriptBytesBase64:4*MiB,bodyBytesBase64:4*MiB,nativeEvidenceBytesBase64:64*KiB,observerEvidenceBytesBase64:64*KiB};
export function classifyEncodedField(field:string):EncodedFieldClassification{
 if(field in exact)return{kind:"canonical",expectedSchema:exact[field]};
 if(field in dynamic)return{kind:"dynamic-canonical",selectorField:dynamic[field]};
 if(field.toLowerCase().includes("signature"))return{kind:"signature",maximumDecodedBytes:64};
 if(field==="publicKeyBase64")return{kind:"public-key",maximumDecodedBytes:32};
 if(field.endsWith("SpkiBase64")||field==="spkiBase64")return{kind:"public-key",maximumDecodedBytes:44};
 if(field.toLowerCase().includes("challenge"))return{kind:"raw",maximumDecodedBytes:32};
 if(field in rawCaps)return field.includes("Evidence")?{kind:"opaque",maximumDecodedBytes:rawCaps[field],producer:field.startsWith("observer")?"BrocaDeliveryObserver":"NativeEvidenceProducer",evidenceTypeField:field.replace("BytesBase64","Type")}:{kind:"raw",maximumDecodedBytes:rawCaps[field]};
 if(field.endsWith("EnvelopeBytesBase64"))return{kind:"dynamic-canonical",selectorField:field.replace("BytesBase64","SchemaVersion")};
 throw new Error(`unclassified encoded field: ${field}`);
}
