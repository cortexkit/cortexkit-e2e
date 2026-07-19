use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use chaos_wire::aimock_v3::{
    AUDIT_JOURNAL_ID, COMMAND_JOURNAL_ID, EPISODE_JOURNAL_ID, NativeStoreJournal,
    SuppliedPublicKey, SuppliedPublicKeyring, V3Schema, ZERO_SHA256,
    domain_payload_digest_for_parity, encode_native_store_frame_v3, parse_v3_artifact_for_parity,
    verify_client_replacement_eligibility_against_supplied_keys,
    verify_receiver_attestation_v3_against_supplied_keys,
    verify_signed_control_envelope_v3_against_supplied_keys,
};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const SPKI_PREFIX: &[u8] = &[
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];
const SIGNED_CONTROL_DOMAIN: &[u8] = b"cortexkit-chaos-control-envelope/v3\0";
const RECEIVER_ATTESTATION_DOMAIN: &[u8] = b"cortexkit-chaos-receiver-attestation/v3\0";
const NORMALIZED_HEAD_DOMAIN: &[u8] = b"cortexkit-chaos-test-only-normalized-store-head/v1\0";
const NORMALIZED_FRAME_VERSION: &str = "chaos.test-only-normalized-native-store-frame/v1";

fn digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}
fn canonical(value: &Value) -> Vec<u8> {
    fn utf16(left: &str, right: &str) -> std::cmp::Ordering {
        left.encode_utf16().cmp(right.encode_utf16())
    }
    fn render(value: &Value) -> String {
        match value {
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {
                serde_json::to_string(value).expect("scalar")
            }
            Value::Array(values) => format!(
                "[{}]",
                values.iter().map(render).collect::<Vec<_>>().join(",")
            ),
            Value::Object(object) => {
                let mut keys = object.keys().collect::<Vec<_>>();
                keys.sort_by(|left, right| utf16(left, right));
                format!(
                    "{{{}}}",
                    keys.into_iter()
                        .map(|key| format!(
                            "{}:{}",
                            serde_json::to_string(key).expect("key"),
                            render(&object[key])
                        ))
                        .collect::<Vec<_>>()
                        .join(",")
                )
            }
        }
    }
    render(value).into_bytes()
}
fn b64(bytes: &[u8]) -> String {
    BASE64.encode(bytes)
}
fn bytes_from(value: &Value, field: &str) -> Vec<u8> {
    BASE64
        .decode(value[field].as_str().expect("base64 fixture field"))
        .expect("base64 fixture bytes")
}
fn unbranded_preview_value(
    journal: &NativeStoreJournal,
    payload: &[u8],
    journal_id: &str,
    sequence: u64,
    previous_head: &str,
    start: u64,
) -> Value {
    let frame = encode_native_store_frame_v3(payload, journal_id, sequence, previous_head)
        .expect("unbranded frame preview");
    let frame_value: Value =
        serde_json::from_slice(&frame[..frame.len() - 1]).expect("preview frame");
    let (device, inode) = journal.descriptor_identity();
    json!({"journalId":journal_id,"fileIdentity":{"device":device,"inode":inode},"sequence":sequence.to_string(),"startOffset":start.to_string(),"endOffset":(start+frame.len() as u64).to_string(),"framedLength":frame.len().to_string(),"previousHeadDigest":previous_head,"payloadSha256":digest(payload),"frameDigest":digest(&frame),"headDigest":frame_value["headDigest"]})
}
fn label(value: &str) -> String {
    digest(value.as_bytes())
}
fn append_u32(target: &mut Vec<u8>, bytes: &[u8]) {
    target.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    target.extend_from_slice(bytes);
}
fn domain_preimage(domain: &str, bytes: &[u8]) -> Vec<u8> {
    let mut output = domain.as_bytes().to_vec();
    output.push(0);
    append_u32(&mut output, bytes);
    output
}
fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}
fn spki(key: &SigningKey) -> Vec<u8> {
    [SPKI_PREFIX, key.verifying_key().as_bytes()].concat()
}
fn public_entry(role: &str, key: &SigningKey) -> SuppliedPublicKey {
    SuppliedPublicKey {
        role: role.to_owned(),
        public_key_base64: b64(key.verifying_key().as_bytes()),
        spki_sha256: digest(&spki(key)),
    }
}
fn sign_control(
    payload_type: &str,
    role: &str,
    key_id: &str,
    key: &SigningKey,
    payload: &Value,
) -> Vec<u8> {
    let payload_bytes = canonical(payload);
    let mut envelope = json!({"schemaVersion":"chaos.signed-control-envelope/v3","protocolVersion":3,"payloadType":payload_type,"signerRole":role,"signerKeyId":key_id,"signerSpkiSha256":digest(&spki(key)),"payloadBase64":b64(&payload_bytes),"payloadSha256":digest(&payload_bytes),"signatureBase64":""});
    let object = envelope.as_object().expect("envelope");
    let mut preimage = SIGNED_CONTROL_DOMAIN.to_vec();
    for field in [
        "schemaVersion",
        "protocolVersion",
        "payloadType",
        "signerRole",
        "signerKeyId",
        "signerSpkiSha256",
    ] {
        let text = if field == "protocolVersion" {
            object[field].as_u64().expect("protocol").to_string()
        } else {
            object[field].as_str().expect("string").to_owned()
        };
        append_u32(&mut preimage, text.as_bytes());
    }
    append_u32(&mut preimage, &payload_bytes);
    envelope["signatureBase64"] = Value::String(b64(&key.sign(&preimage).to_bytes()));
    canonical(&envelope)
}
fn sign_attestation(key_id: &str, key: &SigningKey, command_record: &Value) -> Vec<u8> {
    let command_bytes = canonical(command_record);
    let mut payload = command_record.clone();
    payload["schemaVersion"] = Value::String("chaos.aimock-receiver-attestation/v3".to_owned());
    {
        let object = payload.as_object_mut().expect("attestation");
        object.insert(
            "receiverId".to_owned(),
            Value::String("receiver-v3".to_owned()),
        );
        object.insert(
            "receiverIncarnation".to_owned(),
            Value::String("receiver-incarnation-v3".to_owned()),
        );
        object.insert(
            "receiverRole".to_owned(),
            Value::String("authority-sidecar".to_owned()),
        );
        object.insert("receiverKeyId".to_owned(), Value::String(key_id.to_owned()));
        object.insert(
            "receiverSpkiSha256".to_owned(),
            Value::String(digest(&spki(key))),
        );
        object.insert(
            "commandRecordSha256".to_owned(),
            Value::String(digest(&command_bytes)),
        );
    }
    let payload_bytes = canonical(&payload);
    let mut preimage = RECEIVER_ATTESTATION_DOMAIN.to_vec();
    append_u32(&mut preimage, key_id.as_bytes());
    append_u32(&mut preimage, digest(&command_bytes).as_bytes());
    append_u32(&mut preimage, &payload_bytes);
    let object = payload.as_object_mut().expect("attestation");
    object.insert("signingKeyId".to_owned(), Value::String(key_id.to_owned()));
    object.insert(
        "signatureBase64".to_owned(),
        Value::String(b64(&key.sign(&preimage).to_bytes())),
    );
    canonical(&payload)
}
fn signed_external(
    schema: &str,
    domain: &str,
    role: &str,
    key_id: &str,
    key: &SigningKey,
    payload: &Value,
) -> Vec<u8> {
    let payload_bytes = canonical(payload);
    let signature = key.sign(&domain_preimage(domain, &payload_bytes));
    canonical(
        &json!({"schemaVersion":schema,"signerRole":role,"signerKeyId":key_id,"signerSpkiSha256":digest(&spki(key)),"payloadBase64":b64(&payload_bytes),"payloadSha256":digest(&payload_bytes),"signatureBase64":b64(&signature.to_bytes())}),
    )
}

#[derive(Clone)]
struct SemanticSlotPlan {
    role_to_slot: BTreeMap<String, String>,
    role_to_tuple: BTreeMap<String, (String, String)>,
    tuple_to_role: BTreeMap<(String, String), String>,
}
impl SemanticSlotPlan {
    fn declared(bundle_digest: &str) -> Self {
        Self {
            role_to_slot: BTreeMap::from([
                (
                    format!("content-parent:command-bundle:{bundle_digest}"),
                    "content-parent-directory".to_owned(),
                ),
                (
                    format!("content:command-bundle:{bundle_digest}"),
                    "content-command-bundle".to_owned(),
                ),
                (
                    format!("journal:{AUDIT_JOURNAL_ID}"),
                    "audit-journal".to_owned(),
                ),
                (
                    format!("journal:{COMMAND_JOURNAL_ID}"),
                    "command-journal".to_owned(),
                ),
                (
                    format!("journal:{EPISODE_JOURNAL_ID}"),
                    "episode-journal".to_owned(),
                ),
            ]),
            role_to_tuple: BTreeMap::new(),
            tuple_to_role: BTreeMap::new(),
        }
    }
    fn bind(&mut self, role: &str, device: &str, inode: &str) -> Result<(), String> {
        if !self.role_to_slot.contains_key(role) {
            return Err(format!("undeclared semantic role {role}"));
        }
        let tuple = (device.to_owned(), inode.to_owned());
        if let Some(existing) = self.role_to_tuple.get(role) {
            return Err(if existing == &tuple {
                format!("duplicate semantic role {role}")
            } else {
                format!("same role {role} bound to different tuples")
            });
        }
        if let Some(existing_role) = self.tuple_to_role.get(&tuple)
            && existing_role != role
        {
            return Err(format!(
                "different roles {existing_role} and {role} alias one tuple"
            ));
        }
        self.role_to_tuple.insert(role.to_owned(), tuple.clone());
        self.tuple_to_role.insert(tuple, role.to_owned());
        Ok(())
    }
    fn validate_complete(&self) -> Result<(), String> {
        if self.role_to_slot.keys().collect::<Vec<_>>()
            != self.role_to_tuple.keys().collect::<Vec<_>>()
        {
            return Err("semantic role plan is incomplete".to_owned());
        }
        let slots = self.role_to_slot.values().collect::<BTreeSet<_>>();
        if slots.len() != self.role_to_slot.len() {
            return Err("semantic slots are duplicated".to_owned());
        }
        Ok(())
    }
    fn slot(&self, role: &str) -> &str {
        self.role_to_slot.get(role).expect("declared role")
    }
    fn projection(&self) -> Value {
        Value::Object(
            self.role_to_slot
                .iter()
                .map(|(role, slot)| (role.clone(), Value::String(slot.clone())))
                .collect(),
        )
    }
}

#[derive(Clone)]
struct NormalizedReceipt {
    value: Value,
}
impl NormalizedReceipt {
    fn value(&self) -> Value {
        self.value.clone()
    }
}
struct NormalizedJournal {
    journal_id: String,
    slot: String,
    sequence: u64,
    offset: u64,
    head: String,
}
impl NormalizedJournal {
    fn new(journal_id: &str, slot: &str) -> Self {
        Self {
            journal_id: journal_id.to_owned(),
            slot: slot.to_owned(),
            sequence: 1,
            offset: 0,
            head: ZERO_SHA256.to_owned(),
        }
    }
    fn head_digest(&self, payload: &[u8]) -> String {
        let mut preimage = NORMALIZED_HEAD_DOMAIN.to_vec();
        append_u32(&mut preimage, self.journal_id.as_bytes());
        preimage.extend_from_slice(&self.sequence.to_be_bytes());
        preimage.extend_from_slice(&hex::decode(&self.head).expect("head"));
        preimage.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        preimage.extend_from_slice(payload);
        digest(&preimage)
    }
    fn preview(&self, payload: &[u8]) -> (Vec<u8>, NormalizedReceipt) {
        let head = self.head_digest(payload);
        let mut frame = canonical(
            &json!({"version":NORMALIZED_FRAME_VERSION,"journalId":self.journal_id,"fileIdentitySlot":self.slot,"sequence":self.sequence.to_string(),"previousHeadDigest":self.head,"payloadBase64":b64(payload),"payloadSha256":digest(payload),"headDigest":head}),
        );
        frame.push(b'\n');
        let end = self.offset + frame.len() as u64;
        let receipt = NormalizedReceipt {
            value: json!({"journalId":self.journal_id,"fileIdentitySlot":self.slot,"sequence":self.sequence.to_string(),"startOffset":self.offset.to_string(),"endOffset":end.to_string(),"framedLength":frame.len().to_string(),"previousHeadDigest":self.head,"payloadSha256":digest(payload),"frameDigest":digest(&frame),"headDigest":head}),
        };
        (frame, receipt)
    }
    fn append(&mut self, payload: &[u8]) -> (Vec<u8>, NormalizedReceipt) {
        let (frame, receipt) = self.preview(payload);
        self.offset += frame.len() as u64;
        self.sequence += 1;
        self.head = receipt.value["headDigest"]
            .as_str()
            .expect("head")
            .to_owned();
        (frame, receipt)
    }
}
fn normalized_episode_cut(state: &str, receipt: Option<&NormalizedReceipt>) -> Value {
    json!({"episodeState":state,"storeAppendReceipt":receipt.map(NormalizedReceipt::value)})
}
fn normalize_arm_receipt(actual: &Value, content_slot: &str, parent_slot: &str) -> Value {
    json!({"fileIdentitySlot":content_slot,"parentDirectoryIdentitySlot":parent_slot,"canonicalByteLength":actual["canonicalByteLength"],"commandBundleSha256":actual["commandBundleSha256"],"fileFsyncCompleted":true,"parentDirectoryFsyncCompleted":true})
}

struct TempRoot {
    path: PathBuf,
}
impl TempRoot {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "chaos-aimock-v3-generator-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("time")
                .as_nanos()
        ));
        std::fs::create_dir_all(&path).expect("temp root");
        Self { path }
    }
}
impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}
fn create_journal(path: &Path, id: &str) -> NativeStoreJournal {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(path)
        .expect("journal create");
    NativeStoreJournal::open_and_replay(file, id)
        .expect("journal open")
        .0
}
fn publish_t0(root: &Path, bytes: &[u8]) -> Value {
    let digest_value = digest(bytes);
    let temp = root.join("bundle.tmp");
    let final_path = root.join(format!("{digest_value}.json"));
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&temp)
        .expect("temp bundle");
    file.write_all(bytes).expect("write bundle");
    file.sync_all().expect("bundle fsync");
    let before = file.metadata().expect("bundle fstat");
    file.seek(SeekFrom::Start(0)).expect("bundle seek");
    let mut reread = Vec::new();
    file.read_to_end(&mut reread).expect("bundle reread");
    let after = file.metadata().expect("bundle fstat after");
    assert_eq!(reread, bytes);
    #[cfg(unix)]
    assert_eq!(
        (
            before.dev(),
            before.ino(),
            before.len(),
            before.mode(),
            before.nlink(),
            before.mtime(),
            before.mtime_nsec(),
            before.ctime(),
            before.ctime_nsec()
        ),
        (
            after.dev(),
            after.ino(),
            after.len(),
            after.mode(),
            after.nlink(),
            after.mtime(),
            after.mtime_nsec(),
            after.ctime(),
            after.ctime_nsec()
        )
    );
    std::fs::hard_link(&temp, &final_path).expect("no-replace publish");
    File::open(root)
        .expect("parent open")
        .sync_all()
        .expect("parent fsync");
    let reopened = OpenOptions::new()
        .read(true)
        .open(&final_path)
        .expect("safe reopen");
    let reopened_meta = reopened.metadata().expect("reopen metadata");
    #[cfg(unix)]
    assert_eq!(
        (after.dev(), after.ino(), after.len()),
        (
            reopened_meta.dev(),
            reopened_meta.ino(),
            reopened_meta.len()
        )
    );
    drop(file);
    std::fs::remove_file(&temp).expect("remove temp");
    File::open(root)
        .expect("parent reopen")
        .sync_all()
        .expect("parent sync remove");
    let parent = std::fs::metadata(root).expect("parent metadata");
    #[cfg(unix)]
    {
        json!({"fileIdentity":{"device":reopened_meta.dev().to_string(),"inode":reopened_meta.ino().to_string()},"parentDirectoryIdentity":{"device":parent.dev().to_string(),"inode":parent.ino().to_string()},"canonicalByteLength":bytes.len().to_string(),"commandBundleSha256":digest_value,"fileFsyncCompleted":true,"parentDirectoryFsyncCompleted":true})
    }
}

#[derive(Clone)]
struct AuthenticatedMaterial {
    action_bytes: Vec<u8>,
    action_envelope: Vec<u8>,
    control_bytes: Vec<u8>,
    witness: Value,
    witness_envelope: Vec<u8>,
    freshness: Value,
    freshness_envelope: Vec<u8>,
    bundle_bytes: Vec<u8>,
    keys: SuppliedPublicKeyring,
    receiver_key: SigningKey,
    host_key: SigningKey,
}
fn authenticated_material() -> AuthenticatedMaterial {
    let controller = key(11);
    let witness_key = key(12);
    let freshness_key = key(13);
    let receiver_key = key(14);
    let host_key = key(15);
    let controller_id = "controller-fixture";
    let witness_id = "host-witness-fixture";
    let freshness_id = "admission-fixture";
    let receiver_id = "receiver-fixture";
    let mut keys = SuppliedPublicKeyring::new();
    keys.insert(
        controller_id.to_owned(),
        public_entry("controller", &controller),
    );
    keys.insert(
        witness_id.to_owned(),
        public_entry("host-witness", &witness_key),
    );
    keys.insert(
        freshness_id.to_owned(),
        public_entry("admission-signer", &freshness_key),
    );
    keys.insert(
        receiver_id.to_owned(),
        public_entry("authority-sidecar", &receiver_key),
    );
    keys.insert(
        "replacement-host-fixture".to_owned(),
        public_entry("host-witness", &host_key),
    );
    let genesis = normalized_episode_cut("NoEpisode", None);
    let nonce = label("command-nonce");
    let control = json!({"schemaVersion":"chaos.aimock-control-request/v3","actionId":"action-arm-v3","episode":1,"operation":"ArmLatch","nonce":nonce,"prospectiveAcceptedOrdinal":1,"providerRequestIdentitySha256":null,"expectedPriorJournal":genesis,"matcherBytesBase64":b64(b"matcher-v3"),"matcherSha256":digest(b"matcher-v3")});
    let control_bytes = canonical(&control);
    let action = json!({"schemaVersion":"chaos.action-identity/v3","campaignId":"campaign-v3","scenarioId":"C12","universe":0,"phaseAdmissionSha256":label("phase-admission"),"actionId":"action-arm-v3","providerRequestIdentitySha256":null,"executorTerm":17,"leaseAcquisitionId":"lease-v3","leaseAcquisitionTokenSha256":label("lease-token"),"witnessValidityEpoch":3,"rootGeneration":9,"storageGeneration":null,"operation":"ArmLatch","episode":1,"nonce":nonce,"prospectiveAcceptedOrdinal":1,"expectedPriorJournal":genesis,"receiverEnrollmentDigest":label("receiver-enrollment"),"processActivationDigest":label("process-activation"),"signingFreshnessLeaseDigest":label("freshness-envelope"),"signingAdmissionHeadDigest":label("admission-head"),"controlRequestSha256":digest(&control_bytes)});
    let action_bytes = canonical(&action);
    let action_envelope = sign_control(
        "action-identity",
        "controller",
        controller_id,
        &controller,
        &action,
    );
    let witness = json!({"schemaVersion":"chaos.aimock-witness/v3","campaignId":"campaign-v3","scenarioId":"C12","universe":0,"actionId":"action-arm-v3","episode":1,"operation":"ArmLatch","nonce":nonce,"prospectiveAcceptedOrdinal":1,"providerRequestIdentitySha256":null,"controlRequestSha256":digest(&control_bytes),"receiverEnrollmentDigest":label("receiver-enrollment"),"processActivationDigest":label("process-activation"),"signingAdmissionHeadDigest":label("admission-head"),"witnessValidityEpoch":3});
    let witness_envelope = sign_control(
        "aimock-witness",
        "host-witness",
        witness_id,
        &witness_key,
        &witness,
    );
    let freshness = json!({"schemaVersion":"chaos.aimock-freshness-lease/v3","campaignId":"campaign-v3","receiverEnrollmentDigest":label("receiver-enrollment"),"processActivationDigest":label("process-activation"),"bootId":"boot-v3","leaseId":"freshness-v3","notBefore":"1000","expiresAt":"2000","signingAdmissionHeadDigest":label("admission-head"),"witnessValidityEpoch":3,"rootGeneration":9,"storageGeneration":null});
    let freshness_envelope = sign_control(
        "aimock-freshness-lease",
        "admission-signer",
        freshness_id,
        &freshness_key,
        &freshness,
    );
    let script = b"fixture-response-v3";
    let bundle = json!({"schemaVersion":"chaos.aimock-command-bundle/v3","actionIdentityBase64":b64(&action_bytes),"actionIdentitySha256":digest(&action_bytes),"actionEnvelopeBase64":b64(&action_envelope),"actionEnvelopeSha256":digest(&action_envelope),"controlRequestBase64":b64(&control_bytes),"controlRequestSha256":digest(&control_bytes),"witnessEnvelopeBase64":b64(&witness_envelope),"witnessEnvelopeSha256":digest(&witness_envelope),"freshnessLeaseEnvelopeBase64":b64(&freshness_envelope),"freshnessLeaseEnvelopeSha256":digest(&freshness_envelope),"responseScriptBytesBase64":b64(script),"responseScriptSha256":digest(script),"responseScriptByteLength":script.len().to_string(),"responseStatus":200,"responseContentType":"application/json","nonce":nonce,"operation":"ArmLatch","episode":1});
    let bundle_bytes = canonical(&bundle);
    AuthenticatedMaterial {
        action_bytes,
        action_envelope,
        control_bytes,
        witness,
        witness_envelope,
        freshness,
        freshness_envelope,
        bundle_bytes,
        keys,
        receiver_key,
        host_key,
    }
}
fn command_t1(material: &AuthenticatedMaterial, arm_receipt: Value) -> Value {
    let bundle_digest = digest(&material.bundle_bytes);
    json!({"kind":"CommandApplied","schemaVersion":"chaos.aimock-command-applied/v3","campaignId":"campaign-v3","scenarioId":"C12","universe":0,"phaseAdmissionSha256":label("phase-admission"),"actionId":"action-arm-v3","commandBundleSha256":bundle_digest,"armCommandBundleSha256":bundle_digest,"armT0PublicationReceipt":arm_receipt,"actionIdentitySha256":digest(&material.action_bytes),"actionEnvelopeSha256":digest(&material.action_envelope),"controlRequestSha256":digest(&material.control_bytes),"providerRequestIdentitySha256":null,"witnessEnvelopeSha256":digest(&material.witness_envelope),"freshnessLeaseEnvelopeSha256":digest(&material.freshness_envelope),"receiverEnrollmentDigest":label("receiver-enrollment"),"processActivationDigest":label("process-activation"),"signingFreshnessLeaseDigest":label("freshness-envelope"),"signingAdmissionHeadDigest":label("admission-head"),"preparationId":label("preparation-id"),"nonce":label("command-nonce"),"operation":"ArmLatch","episode":1,"prospectiveAcceptedOrdinal":1,"priorJournal":normalized_episode_cut("NoEpisode",None),"responseScriptSha256":digest(b"fixture-response-v3"),"responseScriptByteLength":"19","responseStatus":200,"responseContentType":"application/json","resultingState":"Armed","reducerFact":{"kind":"ArmLatchAccepted","matcherSha256":digest(b"matcher-v3")}})
}
fn command_record(
    material: &AuthenticatedMaterial,
    arm_receipt: Value,
    t1_preview: Value,
    result_sha: &str,
) -> Value {
    let bundle_digest = digest(&material.bundle_bytes);
    json!({"schemaVersion":"chaos.aimock-command-record/v3","commandBundleSha256":bundle_digest,"armCommandBundleSha256":bundle_digest,"armT0PublicationReceipt":arm_receipt,"responseScriptSha256":digest(b"fixture-response-v3"),"responseScriptByteLength":"19","responseStatus":200,"responseContentType":"application/json","campaignId":"campaign-v3","scenarioId":"C12","universe":0,"phaseAdmissionSha256":label("phase-admission"),"actionId":"action-arm-v3","providerRequestIdentitySha256":null,"executorTerm":17,"leaseAcquisitionId":"lease-v3","leaseAcquisitionTokenSha256":label("lease-token"),"witnessValidityEpoch":3,"rootGeneration":9,"storageGeneration":null,"actionIdentitySha256":digest(&material.action_bytes),"actionEnvelopeSha256":digest(&material.action_envelope),"controlRequestSha256":digest(&material.control_bytes),"witnessEnvelopeSha256":digest(&material.witness_envelope),"freshnessLeaseEnvelopeSha256":digest(&material.freshness_envelope),"receiverEnrollmentDigest":label("receiver-enrollment"),"processActivationDigest":label("process-activation"),"signingFreshnessLeaseDigest":label("freshness-envelope"),"signingAdmissionHeadDigest":label("admission-head"),"preparationId":label("preparation-id"),"nonce":label("command-nonce"),"operation":"ArmLatch","episode":1,"prospectiveAcceptedOrdinal":1,"priorJournal":normalized_episode_cut("NoEpisode",None),"prospectiveCommittedT1":t1_preview,"resultingState":"Armed","resultStatus":"Accepted","resultSha256":result_sha,"terminalCause":null})
}
fn command_p0(
    material: &AuthenticatedMaterial,
    arm_receipt: Value,
    t1_preview: Value,
    record_bytes: &[u8],
    attestation_bytes: &[u8],
    result_bytes: &[u8],
) -> Value {
    let bundle_digest = digest(&material.bundle_bytes);
    json!({"schemaVersion":"chaos.aimock-command-prepared/v1","preparationId":label("preparation-id"),"actionIdentityBase64":b64(&material.action_bytes),"actionIdentitySha256":digest(&material.action_bytes),"actionEnvelopeBase64":b64(&material.action_envelope),"actionEnvelopeSha256":digest(&material.action_envelope),"controlRequestBase64":b64(&material.control_bytes),"controlRequestSha256":digest(&material.control_bytes),"witnessEnvelopeBase64":b64(&material.witness_envelope),"witnessEnvelopeSha256":digest(&material.witness_envelope),"freshnessLeaseEnvelopeBase64":b64(&material.freshness_envelope),"freshnessLeaseEnvelopeSha256":digest(&material.freshness_envelope),"commandBundleSha256":bundle_digest,"armCommandBundleSha256":bundle_digest,"armT0PublicationReceipt":arm_receipt,"responseScriptSha256":digest(b"fixture-response-v3"),"responseScriptByteLength":"19","responseStatus":200,"responseContentType":"application/json","priorJournal":normalized_episode_cut("NoEpisode",None),"prospectiveCommittedT1":t1_preview,"commandRecordBase64":b64(record_bytes),"commandRecordSha256":digest(record_bytes),"receiverAttestationBase64":b64(attestation_bytes),"receiverAttestationSha256":digest(attestation_bytes),"receiverEnrollmentDigest":label("receiver-enrollment"),"processActivationDigest":label("process-activation"),"signingFreshnessLeaseDigest":label("freshness-envelope"),"signingAdmissionHeadDigest":label("admission-head"),"nonce":label("command-nonce"),"prospectiveAcceptedOrdinal":1,"episode":1,"operation":"ArmLatch","resultBytesBase64":b64(result_bytes),"resultSha256":digest(result_bytes),"resultStatus":"Accepted"})
}
fn command_t2(p0: Value, p0_receipt: Value, t1_receipt: Value) -> Value {
    json!({"schemaVersion":"chaos.aimock-command-committed/v3","preparationId":p0["preparationId"],"preparationReceipt":p0_receipt,"commandBundleSha256":p0["commandBundleSha256"],"armCommandBundleSha256":p0["armCommandBundleSha256"],"armT0PublicationReceipt":p0["armT0PublicationReceipt"],"responseScriptSha256":p0["responseScriptSha256"],"responseScriptByteLength":p0["responseScriptByteLength"],"responseStatus":p0["responseStatus"],"responseContentType":p0["responseContentType"],"priorJournal":p0["priorJournal"],"prospectiveCommittedT1":p0["prospectiveCommittedT1"],"committedT1Receipt":t1_receipt,"commandRecordBase64":p0["commandRecordBase64"],"commandRecordSha256":p0["commandRecordSha256"],"receiverAttestationBase64":p0["receiverAttestationBase64"],"receiverAttestationSha256":p0["receiverAttestationSha256"],"receiverEnrollmentDigest":p0["receiverEnrollmentDigest"],"processActivationDigest":p0["processActivationDigest"],"signingFreshnessLeaseDigest":p0["signingFreshnessLeaseDigest"],"signingAdmissionHeadDigest":p0["signingAdmissionHeadDigest"],"nonce":p0["nonce"],"acceptedOrdinal":p0["prospectiveAcceptedOrdinal"],"episode":p0["episode"],"operation":p0["operation"],"resultBytesBase64":p0["resultBytesBase64"],"resultSha256":p0["resultSha256"],"resultStatus":p0["resultStatus"]})
}
fn command_t3(t2: Value, t2_receipt: Value) -> Value {
    json!({"schemaVersion":"chaos.aimock-attestation-stored/v3","preparationId":t2["preparationId"],"preparationReceipt":t2["preparationReceipt"],"commandBundleSha256":t2["commandBundleSha256"],"armCommandBundleSha256":t2["armCommandBundleSha256"],"armT0PublicationReceipt":t2["armT0PublicationReceipt"],"responseScriptSha256":t2["responseScriptSha256"],"responseScriptByteLength":t2["responseScriptByteLength"],"responseStatus":t2["responseStatus"],"responseContentType":t2["responseContentType"],"committedT1Receipt":t2["committedT1Receipt"],"commandCommittedT2Receipt":t2_receipt,"commandRecordSha256":t2["commandRecordSha256"],"receiverAttestationBase64":t2["receiverAttestationBase64"],"receiverAttestationSha256":t2["receiverAttestationSha256"],"receiverEnrollmentDigest":t2["receiverEnrollmentDigest"],"processActivationDigest":t2["processActivationDigest"],"signingFreshnessLeaseDigest":t2["signingFreshnessLeaseDigest"],"signingAdmissionHeadDigest":t2["signingAdmissionHeadDigest"],"nonce":t2["nonce"],"acceptedOrdinal":t2["acceptedOrdinal"],"episode":t2["episode"],"operation":t2["operation"],"resultBytesBase64":t2["resultBytesBase64"],"resultSha256":t2["resultSha256"],"resultStatus":t2["resultStatus"]})
}
fn artifact(payload: &[u8], frame: &[u8], receipt: &NormalizedReceipt) -> Value {
    json!({"payloadBytesBase64":b64(payload),"payloadSha256":digest(payload),"normalizedFrameBytesBase64":b64(frame),"normalizedFrameSha256":digest(frame),"normalizedReceipt":receipt.value()})
}

fn normalized_command_chain(
    material: &AuthenticatedMaterial,
    normalized_arm: Value,
    plan: &SemanticSlotPlan,
) -> Value {
    let mut episodes = NormalizedJournal::new(
        EPISODE_JOURNAL_ID,
        plan.slot(&format!("journal:{EPISODE_JOURNAL_ID}")),
    );
    let mut commands = NormalizedJournal::new(
        COMMAND_JOURNAL_ID,
        plan.slot(&format!("journal:{COMMAND_JOURNAL_ID}")),
    );
    let t1 = command_t1(material, normalized_arm.clone());
    let t1_bytes = canonical(&t1);
    let (_, t1_preview) = episodes.preview(&t1_bytes);
    let result_bytes = canonical(&json!({"status":"Accepted","state":"Armed"}));
    let record = command_record(
        material,
        normalized_arm.clone(),
        t1_preview.value(),
        &digest(&result_bytes),
    );
    let record_bytes = canonical(&record);
    let attestation_bytes = sign_attestation("receiver-fixture", &material.receiver_key, &record);
    let p0 = command_p0(
        material,
        normalized_arm,
        t1_preview.value(),
        &record_bytes,
        &attestation_bytes,
        &result_bytes,
    );
    let p0_bytes = canonical(&p0);
    let (p0_frame, p0_receipt) = commands.append(&p0_bytes);
    let (t1_frame, t1_receipt) = episodes.append(&t1_bytes);
    assert_eq!(t1_preview.value(), t1_receipt.value());
    let t2 = command_t2(p0.clone(), p0_receipt.value(), t1_receipt.value());
    let t2_bytes = canonical(&t2);
    let (t2_frame, t2_receipt) = commands.append(&t2_bytes);
    let t3 = command_t3(t2.clone(), t2_receipt.value());
    let t3_bytes = canonical(&t3);
    let (t3_frame, t3_receipt) = commands.append(&t3_bytes);
    json!({"commandRecordBytesBase64":b64(&record_bytes),"receiverAttestationBytesBase64":b64(&attestation_bytes),"resultBytesBase64":b64(&result_bytes),"P0":artifact(&p0_bytes,&p0_frame,&p0_receipt),"T1":artifact(&t1_bytes,&t1_frame,&t1_receipt),"T2":artifact(&t2_bytes,&t2_frame,&t2_receipt),"T3":artifact(&t3_bytes,&t3_frame,&t3_receipt)})
}

fn actual_command_chain(
    material: &AuthenticatedMaterial,
    actual_arm: Value,
    commands: &mut NativeStoreJournal,
    episodes: &mut NativeStoreJournal,
) -> Value {
    let t1 = command_t1(material, actual_arm.clone());
    let t1_bytes = canonical(&t1);
    parse_v3_artifact_for_parity(&t1_bytes, V3Schema::CommandApplied).expect("T1 schema");
    let t1_preview =
        unbranded_preview_value(episodes, &t1_bytes, EPISODE_JOURNAL_ID, 1, ZERO_SHA256, 0);
    let result_bytes = canonical(&json!({"status":"Accepted","state":"Armed"}));
    let record = command_record(
        material,
        actual_arm.clone(),
        t1_preview.clone(),
        &digest(&result_bytes),
    );
    let record_bytes = canonical(&record);
    parse_v3_artifact_for_parity(&record_bytes, V3Schema::CommandRecord).expect("record schema");
    let attestation_bytes = sign_attestation("receiver-fixture", &material.receiver_key, &record);
    verify_receiver_attestation_v3_against_supplied_keys(
        &attestation_bytes,
        &record_bytes,
        &material.keys,
    )
    .expect("actual attestation");
    let p0 = command_p0(
        material,
        actual_arm,
        t1_preview.clone(),
        &record_bytes,
        &attestation_bytes,
        &result_bytes,
    );
    let p0_bytes = canonical(&p0);
    parse_v3_artifact_for_parity(&p0_bytes, V3Schema::CommandPrepared).expect("P0 schema");
    let p0_receipt = commands.append_and_sync(&p0_bytes).expect("P0 append");
    let t1_receipt = episodes.append_and_sync(&t1_bytes).expect("T1 append");
    assert_eq!(t1_preview.clone(), t1_receipt.to_embedded_value());
    let t2 = command_t2(
        p0,
        p0_receipt.to_embedded_value(),
        t1_receipt.to_embedded_value(),
    );
    let t2_bytes = canonical(&t2);
    parse_v3_artifact_for_parity(&t2_bytes, V3Schema::CommandCommitted).expect("T2 schema");
    let t2_receipt = commands.append_and_sync(&t2_bytes).expect("T2 append");
    let t3 = command_t3(t2, t2_receipt.to_embedded_value());
    let t3_bytes = canonical(&t3);
    parse_v3_artifact_for_parity(&t3_bytes, V3Schema::AttestationStored).expect("T3 schema");
    let t3_receipt = commands.append_and_sync(&t3_bytes).expect("T3 append");
    json!({"p0":p0_receipt.to_embedded_value(),"t1":t1_receipt.to_embedded_value(),"t2":t2_receipt.to_embedded_value(),"t3":t3_receipt.to_embedded_value(),"recordBytesBase64":b64(&record_bytes),"attestationBytesBase64":b64(&attestation_bytes)})
}

fn make_death(
    material: &AuthenticatedMaterial,
    attempt: u64,
    prior: &NormalizedReceipt,
    attempt_receipts: Option<(&NormalizedReceipt, &NormalizedReceipt)>,
    state: &str,
    suffix: &str,
    verify_production: bool,
) -> (Vec<u8>, Vec<u8>) {
    let event = format!("death-event-{attempt}-{suffix}");
    let host_pid = 7000 + attempt;
    let host_start = format!("12345{attempt}");
    let death_payload = json!({"schemaVersion":"chaos.aimock-client-death-envelope/v1","eventId":event,"campaignId":"campaign-v3","scenarioId":"C12","universe":0,"episode":1,"actionId":"action-arm-v3","expectedPriorState":state,"expectedPriorStoreReceipt":prior.value(),"attempt":attempt,"clientHostPid":host_pid,"clientHostStart":host_start,"receiverEnrollmentDigest":label("receiver-enrollment"),"processActivationDigest":label("process-activation"),"admissionHeadDigest":label("admission-head")});
    let death_envelope = signed_external(
        "chaos.aimock-client-death-envelope-signed/v1",
        "cortexkit-chaos-aimock-client-death-envelope/v1",
        "host-witness",
        "replacement-host-fixture",
        &material.host_key,
        &death_payload,
    );
    let freshness = &material.freshness_envelope;
    let (handler_ref, process_ref, handler_inc, provider, entered, current) = if attempt == 0 {
        (
            Value::Null,
            Value::Null,
            Value::Null,
            Value::Null,
            Value::Null,
            Value::Null,
        )
    } else {
        let (entered, current) = attempt_receipts.expect("attempt receipts");
        (
            json!(format!("handler-{attempt}")),
            json!(format!("process-{attempt}")),
            json!(format!("handler-inc-{attempt}")),
            json!(label(&format!("provider-{attempt}"))),
            entered.value(),
            current.value(),
        )
    };
    let proof_payload = json!({"actionId":"action-arm-v3","episode":1,"expectedPriorStoreReceipt":prior.value(),"expectedPriorState":state,"proofId":format!("proof-{attempt}-{suffix}"),"enrollmentId":"death-enrollment-v3","witnessRef":"host-witness-v3","outcome":"conclusive-death","boundClientRef":"bound-client-v3","clientBindingId":"binding-v3","handlerRef":handler_ref,"clientRef":if attempt==0 { json!("bound-client-v3") } else { json!(format!("client-{attempt}")) },"processRef":process_ref,"clientIncarnationRef":format!("client-inc-{attempt}"),"handlerIncarnationRef":handler_inc,"lockedProviderIdentityDigest":provider,"attempt":attempt,"handlerEnteredReceipt":entered,"currentAttemptReceipt":current,"clientHostPid":host_pid,"clientHostStart":host_start,"receiverEnrollmentDigest":label("receiver-enrollment"),"processActivationDigest":label("process-activation"),"admissionHeadDigest":label("admission-head"),"deathEnvelopeSha256":digest(&death_envelope),"freshnessLeaseEnvelopeSha256":digest(freshness)});
    let proof_bytes_payload = canonical(&proof_payload);
    let proof = json!({"proofPayload":proof_payload,"proofDigest":domain_payload_digest_for_parity("cortexkit-chaos-aimock-death-proof/v1",&proof_bytes_payload).expect("proof digest")});
    let proof_bytes = canonical(&proof);
    if verify_production {
        parse_v3_artifact_for_parity(&proof_bytes, V3Schema::AimockDeathProof)
            .expect("proof schema");
    }
    let outer = json!({"schemaVersion":"chaos.aimock-client-death-attested/v1","eventId":event,"campaignId":"campaign-v3","scenarioId":"C12","universe":0,"episode":1,"actionId":"action-arm-v3","expectedPriorState":state,"expectedPriorStoreReceipt":prior.value(),"attempt":attempt,"clientHostPid":host_pid,"clientHostStart":host_start,"receiverEnrollmentDigest":label("receiver-enrollment"),"processActivationDigest":label("process-activation"),"admissionHeadDigest":label("admission-head"),"deathEnvelopeBytesBase64":b64(&death_envelope),"deathEnvelopeSha256":digest(&death_envelope),"aimockDeathProofBytesBase64":b64(&proof_bytes),"aimockDeathProofSha256":digest(&proof_bytes),"freshnessLeaseEnvelopeBytesBase64":b64(freshness),"freshnessLeaseEnvelopeSha256":digest(freshness)});
    let outer_bytes = canonical(&outer);
    if verify_production {
        parse_v3_artifact_for_parity(&outer_bytes, V3Schema::ClientDeathAttested)
            .expect("outer death schema");
    }
    (outer_bytes, proof_bytes)
}
fn replacement(
    material: &AuthenticatedMaterial,
    old_death: &[u8],
    old_proof: &[u8],
    prior: &NormalizedReceipt,
    arm: Value,
    verify_production: bool,
) -> (Vec<u8>, Vec<u8>) {
    let payload = json!({"schemaVersion":"chaos.aimock-client-replacement-eligibility/v1","replacementEventId":"replacement-event-v3","campaignId":"campaign-v3","scenarioId":"C12","universe":0,"episode":1,"actionId":"action-arm-v3","attempt":2,"receiverId":"receiver-v3","receiverIncarnation":"receiver-incarnation-v3","receiverEnrollmentDigest":label("receiver-enrollment"),"processActivationDigest":label("process-activation"),"newClientRef":"client-2","newProcessRef":"process-2","newClientHostPid":8002,"newClientHostStart":"223344","newClientIncarnationRef":"client-inc-2","clientBindingId":"binding-v3","oldDeathEnvelopeBytesBase64":b64(old_death),"oldDeathEnvelopeSha256":digest(old_death),"oldAimockDeathProofBytesBase64":b64(old_proof),"oldAimockDeathProofSha256":digest(old_proof),"oldDeathFrameReceipt":prior.value(),"priorState":"ReleaseAuthorized","priorPayloadBase64":b64(b"release-authorized-payload"),"priorPayloadSha256":digest(b"release-authorized-payload"),"priorStoreReceipt":prior.value(),"armCommandBundleSha256":digest(&material.bundle_bytes),"armT0PublicationReceipt":arm,"responseScriptSha256":digest(b"fixture-response-v3"),"responseScriptByteLength":"19","responseStatus":200,"responseContentType":"application/json","lockedProviderIdentityDigest":label("provider-locked"),"freshnessLeaseEnvelopeBytesBase64":b64(&material.freshness_envelope),"freshnessLeaseEnvelopeSha256":digest(&material.freshness_envelope),"admissionHeadDigest":label("admission-head"),"executorTerm":17,"phaseAdmissionSha256":label("phase-admission")});
    let payload_bytes = canonical(&payload);
    if verify_production {
        parse_v3_artifact_for_parity(&payload_bytes, V3Schema::ClientReplacementEligibility)
            .expect("replacement payload");
    }
    let envelope = signed_external(
        "chaos.aimock-client-replacement-eligibility-envelope/v1",
        "cortexkit-chaos-aimock-client-replacement-eligibility/v1",
        "host-witness",
        "replacement-host-fixture",
        &material.host_key,
        &payload,
    );
    if verify_production {
        verify_client_replacement_eligibility_against_supplied_keys(&envelope, &material.keys)
            .expect("replacement signature");
    }
    (payload_bytes, envelope)
}

fn generate() -> Value {
    let root = TempRoot::new();
    let material = authenticated_material();
    parse_v3_artifact_for_parity(&material.action_bytes, V3Schema::ActionIdentity).expect("action");
    verify_signed_control_envelope_v3_against_supplied_keys(
        &material.action_envelope,
        V3Schema::ActionIdentity,
        &material.keys,
    )
    .expect("action signature");
    verify_signed_control_envelope_v3_against_supplied_keys(
        &material.witness_envelope,
        V3Schema::Witness,
        &material.keys,
    )
    .expect("witness signature");
    verify_signed_control_envelope_v3_against_supplied_keys(
        &material.freshness_envelope,
        V3Schema::FreshnessLease,
        &material.keys,
    )
    .expect("freshness signature");
    parse_v3_artifact_for_parity(&material.control_bytes, V3Schema::ControlRequest)
        .expect("control");
    parse_v3_artifact_for_parity(&material.bundle_bytes, V3Schema::CommandBundle).expect("bundle");
    let bundle_root = root.path.join("bundles");
    std::fs::create_dir(&bundle_root).expect("bundle dir");
    let actual_arm = publish_t0(&bundle_root, &material.bundle_bytes);
    let bundle_digest = digest(&material.bundle_bytes);
    let mut plan = SemanticSlotPlan::declared(&bundle_digest);
    let file_identity = actual_arm["fileIdentity"]
        .as_object()
        .expect("file identity");
    plan.bind(
        &format!("content:command-bundle:{bundle_digest}"),
        file_identity["device"].as_str().expect("device"),
        file_identity["inode"].as_str().expect("inode"),
    )
    .expect("bind bundle");
    let parent_identity = actual_arm["parentDirectoryIdentity"]
        .as_object()
        .expect("parent identity");
    plan.bind(
        &format!("content-parent:command-bundle:{bundle_digest}"),
        parent_identity["device"].as_str().expect("parent device"),
        parent_identity["inode"].as_str().expect("parent inode"),
    )
    .expect("bind bundle parent");
    let commands_path = root.path.join("commands.jsonl");
    let episodes_path = root.path.join("episodes.jsonl");
    let audit_path = root.path.join("audit.jsonl");
    let mut commands = create_journal(&commands_path, COMMAND_JOURNAL_ID);
    let mut episodes = create_journal(&episodes_path, EPISODE_JOURNAL_ID);
    let mut audit = create_journal(&audit_path, AUDIT_JOURNAL_ID);
    let (commands_dev, commands_ino) = commands.descriptor_identity();
    plan.bind(
        &format!("journal:{COMMAND_JOURNAL_ID}"),
        commands_dev,
        commands_ino,
    )
    .expect("bind commands");
    let (episodes_dev, episodes_ino) = episodes.descriptor_identity();
    plan.bind(
        &format!("journal:{EPISODE_JOURNAL_ID}"),
        episodes_dev,
        episodes_ino,
    )
    .expect("bind episodes");
    let (audit_dev, audit_ino) = audit.descriptor_identity();
    plan.bind(&format!("journal:{AUDIT_JOURNAL_ID}"), audit_dev, audit_ino)
        .expect("bind audit");
    plan.validate_complete().expect("complete plan");
    assert_ne!((commands_dev, commands_ino), (episodes_dev, episodes_ino));
    assert_ne!((commands_dev, commands_ino), (audit_dev, audit_ino));
    let actual_chain =
        actual_command_chain(&material, actual_arm.clone(), &mut commands, &mut episodes);
    let actual_p0 = NormalizedReceipt {
        value: actual_chain["p0"].clone(),
    };
    let actual_t1 = NormalizedReceipt {
        value: actual_chain["t1"].clone(),
    };
    let actual_t2 = NormalizedReceipt {
        value: actual_chain["t2"].clone(),
    };
    let (_actual_death0, _actual_proof0) = make_death(
        &material,
        0,
        &actual_t1,
        None,
        "Armed",
        "actual-attempt0",
        true,
    );
    let (actual_death1, actual_proof1) = make_death(
        &material,
        1,
        &actual_t1,
        Some((&actual_p0, &actual_t2)),
        "Held",
        "actual-attempt1",
        true,
    );
    let (_actual_death2, _actual_proof2) = make_death(
        &material,
        2,
        &actual_t1,
        Some((&actual_p0, &actual_t2)),
        "DeliveryStarted",
        "actual-attempt2",
        true,
    );
    let _actual_replacement = replacement(
        &material,
        &actual_death1,
        &actual_proof1,
        &actual_t1,
        actual_arm.clone(),
        true,
    );
    let actual_rejected_result =
        canonical(&json!({"status":"Rejected","reason":"PriorStateMismatch"}));
    let actual_rejected = canonical(
        &json!({"schemaVersion":"chaos.aimock-command-rejected/v3","nonce":label("rejected-nonce"),"acceptControlCommandRequestBytesBase64":b64(&material.control_bytes),"acceptControlCommandRequestSha256":digest(&material.control_bytes),"rejectedCommandBundleBase64":b64(&material.bundle_bytes),"rejectedCommandBundleSha256":bundle_digest,"rejectionResultBytesBase64":b64(&actual_rejected_result),"rejectionResultSha256":digest(&actual_rejected_result),"rejectionResultStatus":"Rejected","priorJournal":{"episodeState":"Armed","storeAppendReceipt":actual_t1.value()},"operation":"ReleaseLatch","episode":1,"observedReceiverEnrollmentDigest":label("receiver-enrollment"),"observedProcessActivationDigest":label("process-activation"),"observedFreshnessLeaseDigest":label("freshness-envelope"),"observedAdmissionHeadDigest":label("admission-head")}),
    );
    parse_v3_artifact_for_parity(&actual_rejected, V3Schema::CommandRejected)
        .expect("actual rejection");
    audit
        .append_and_sync(&actual_rejected)
        .expect("append rejection");
    let actual_abandonment_result =
        canonical(&json!({"status":"PreparationAbandoned","retryRequiresFreshNonce":true}));
    let actual_abandonment = canonical(
        &json!({"schemaVersion":"chaos.aimock-command-preparation-abandoned/v1","preparationId":label("abandoned-preparation"),"commandBundleSha256":bundle_digest,"commandRecordSha256":digest(&bytes_from(&actual_chain,"recordBytesBase64")),"receiverAttestationSha256":digest(&bytes_from(&actual_chain,"attestationBytesBase64")),"priorJournal":{"episodeState":"Armed","storeAppendReceipt":actual_t1.value()},"prospectiveCommittedT1":actual_t1.value(),"nonce":label("abandoned-nonce"),"acceptControlCommandRequestBytesBase64":b64(&material.control_bytes),"acceptControlCommandRequestSha256":digest(&material.control_bytes),"abandonmentResultBytesBase64":b64(&actual_abandonment_result),"abandonmentResultSha256":digest(&actual_abandonment_result),"abandonmentResultStatus":"PreparationAbandoned","episode":1,"operation":"ReleaseLatch","abandonmentReason":"AuthorityNoLongerLive","observedReceiverEnrollmentDigest":label("receiver-enrollment"),"observedProcessActivationDigest":label("process-activation"),"observedFreshnessLeaseDigest":label("freshness-envelope"),"observedAdmissionHeadDigest":label("admission-head")}),
    );
    parse_v3_artifact_for_parity(&actual_abandonment, V3Schema::CommandPreparationAbandoned)
        .expect("actual abandonment");
    audit
        .append_and_sync(&actual_abandonment)
        .expect("append abandonment");
    drop(commands);
    drop(episodes);
    drop(audit);
    for (path, id) in [
        (&commands_path, COMMAND_JOURNAL_ID),
        (&episodes_path, EPISODE_JOURNAL_ID),
        (&audit_path, AUDIT_JOURNAL_ID),
    ] {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .expect("reopen journal");
        let (_, receipts) = NativeStoreJournal::open_and_replay(file, id).expect("replay journal");
        if id == COMMAND_JOURNAL_ID {
            assert_eq!(receipts.len(), 3);
        } else if id == EPISODE_JOURNAL_ID {
            assert_eq!(receipts.len(), 1);
        } else {
            assert_eq!(receipts.len(), 2);
        }
    }
    let normalized_arm = normalize_arm_receipt(
        &actual_arm,
        plan.slot(&format!("content:command-bundle:{bundle_digest}")),
        plan.slot(&format!("content-parent:command-bundle:{bundle_digest}")),
    );
    let normalized_chain = normalized_command_chain(&material, normalized_arm.clone(), &plan);
    let p0_receipt = NormalizedReceipt {
        value: normalized_chain["P0"]["normalizedReceipt"].clone(),
    };
    let t1_receipt = NormalizedReceipt {
        value: normalized_chain["T1"]["normalizedReceipt"].clone(),
    };
    let t2_receipt = NormalizedReceipt {
        value: normalized_chain["T2"]["normalizedReceipt"].clone(),
    };
    let (death0, proof0) = make_death(&material, 0, &t1_receipt, None, "Armed", "attempt0", false);
    let (death1, proof1) = make_death(
        &material,
        1,
        &t1_receipt,
        Some((&p0_receipt, &t2_receipt)),
        "Held",
        "attempt1",
        false,
    );
    let (death2, proof2) = make_death(
        &material,
        2,
        &t1_receipt,
        Some((&p0_receipt, &t2_receipt)),
        "DeliveryStarted",
        "attempt2",
        false,
    );
    let (replacement_payload, replacement_envelope) = replacement(
        &material,
        &death1,
        &proof1,
        &t1_receipt,
        normalized_arm.clone(),
        false,
    );
    let aborted = json!({"kind":"Aborted","schemaVersion":"chaos.aimock-aborted/v3","campaignId":"campaign-v3","scenarioId":"C12","universe":0,"episode":1,"actionId":"action-arm-v3","priorJournal":normalized_episode_cut("AbortAuthorized",Some(&t1_receipt)),"terminalState":"Aborted","cause":"SignedAbortBeforeDelivery","diagnosticDetail":null,"completeAuthorizedAbortProof":{"abortAuthorizedPriorReceipt":t1_receipt.value(),"actionIdentitySha256":digest(&material.action_bytes),"actionEnvelopeSha256":digest(&material.action_envelope),"controlRequestSha256":digest(&material.control_bytes),"witnessEnvelopeSha256":digest(&material.witness_envelope),"freshnessLeaseEnvelopeSha256":digest(&material.freshness_envelope),"receiverEnrollmentDigest":label("receiver-enrollment"),"processActivationDigest":label("process-activation"),"signingFreshnessLeaseDigest":label("freshness-envelope"),"signingAdmissionHeadDigest":label("admission-head"),"handlerIdentity":{"kind":"ExactHandlerAttempt","handlerId":"handler-1","attempt":1,"providerRequestIdentitySha256":label("provider-locked"),"handlerEnteredReceipt":t1_receipt.value()},"completionCause":"SignedAbortBeforeDelivery"}});
    let aborted_bytes = canonical(&aborted);
    let abandoned = json!({"kind":"Abandoned","schemaVersion":"chaos.aimock-abandoned/v3","campaignId":"campaign-v3","scenarioId":"C12","universe":0,"episode":1,"actionId":"action-arm-v3","priorJournal":normalized_episode_cut("AbortAuthorized",Some(&t1_receipt)),"terminalState":"Abandoned","cause":"CrashRecoveredBeforeAbortTerminal","diagnosticDetail":null,"proofRef":"old-sidecar-death-v3"});
    let abandoned_bytes = canonical(&abandoned);
    let rejected_result = canonical(&json!({"status":"Rejected","reason":"PriorStateMismatch"}));
    let rejected = json!({"schemaVersion":"chaos.aimock-command-rejected/v3","nonce":label("rejected-nonce"),"acceptControlCommandRequestBytesBase64":b64(&material.control_bytes),"acceptControlCommandRequestSha256":digest(&material.control_bytes),"rejectedCommandBundleBase64":b64(&material.bundle_bytes),"rejectedCommandBundleSha256":bundle_digest,"rejectionResultBytesBase64":b64(&rejected_result),"rejectionResultSha256":digest(&rejected_result),"rejectionResultStatus":"Rejected","priorJournal":normalized_episode_cut("Armed",Some(&t1_receipt)),"operation":"ReleaseLatch","episode":1,"observedReceiverEnrollmentDigest":label("receiver-enrollment"),"observedProcessActivationDigest":label("process-activation"),"observedFreshnessLeaseDigest":label("freshness-envelope"),"observedAdmissionHeadDigest":label("admission-head")});
    let rejected_bytes = canonical(&rejected);
    let abandonment_result =
        canonical(&json!({"status":"PreparationAbandoned","retryRequiresFreshNonce":true}));
    let abandoned_preparation = json!({"schemaVersion":"chaos.aimock-command-preparation-abandoned/v1","preparationId":label("abandoned-preparation"),"commandBundleSha256":bundle_digest,"commandRecordSha256":digest(BASE64.decode(normalized_chain["commandRecordBytesBase64"].as_str().expect("record")).expect("record" ).as_slice()),"receiverAttestationSha256":digest(BASE64.decode(normalized_chain["receiverAttestationBytesBase64"].as_str().expect("attestation")).expect("attestation").as_slice()),"priorJournal":normalized_episode_cut("Armed",Some(&t1_receipt)),"prospectiveCommittedT1":t1_receipt.value(),"nonce":label("abandoned-nonce"),"acceptControlCommandRequestBytesBase64":b64(&material.control_bytes),"acceptControlCommandRequestSha256":digest(&material.control_bytes),"abandonmentResultBytesBase64":b64(&abandonment_result),"abandonmentResultSha256":digest(&abandonment_result),"abandonmentResultStatus":"PreparationAbandoned","episode":1,"operation":"ReleaseLatch","abandonmentReason":"AuthorityNoLongerLive","observedReceiverEnrollmentDigest":label("receiver-enrollment"),"observedProcessActivationDigest":label("process-activation"),"observedFreshnessLeaseDigest":label("freshness-envelope"),"observedAdmissionHeadDigest":label("admission-head")});
    let abandoned_preparation_bytes = canonical(&abandoned_preparation);
    let mut normalized_audit = NormalizedJournal::new(
        AUDIT_JOURNAL_ID,
        plan.slot(&format!("journal:{AUDIT_JOURNAL_ID}")),
    );
    let (rejected_frame, rejected_receipt) = normalized_audit.append(&rejected_bytes);
    let (abandonment_frame, abandonment_receipt) =
        normalized_audit.append(&abandoned_preparation_bytes);
    let rejection_vector = json!({"payloadBytesBase64":b64(&rejected_bytes),"payloadSha256":digest(&rejected_bytes),"normalizedFrameBytesBase64":b64(&rejected_frame),"normalizedFrameSha256":digest(&rejected_frame),"normalizedReceipt":rejected_receipt.value()});
    let abandonment_vector = json!({"payloadBytesBase64":b64(&abandoned_preparation_bytes),"payloadSha256":digest(&abandoned_preparation_bytes),"normalizedFrameBytesBase64":b64(&abandonment_frame),"normalizedFrameSha256":digest(&abandonment_frame),"normalizedReceipt":abandonment_receipt.value()});
    let mut roles = plan
        .role_to_slot
        .iter()
        .map(|(role, slot)| json!({"semanticKey":role,"fileIdentitySlot":slot}))
        .collect::<Vec<_>>();
    roles.sort_by_key(canonical);
    let corpus = json!({"schemaVersion":"chaos.aimock-authority-normalized-corpus/v3","normalization":{"testOnly":true,"frameVersion":NORMALIZED_FRAME_VERSION,"semanticRolePlan":roles,"roleProjection":plan.projection(),"parentDirectoryIdentityObservedAtRuntime":true},"limits":{"signedArtifactBytes":192*1024,"controlRequestBytes":1024*1024,"commandBundleBytes":10*1024*1024,"transactionFrameBytes":16*1024*1024,"lifecycleRecoveryFrameBytes":1024*1024,"providerDeliveryFrameBytes":6*1024*1024,"providerBodyBytes":4*1024*1024,"responseScriptBytes":4*1024*1024,"aggregateConnectionBytes":16*1024*1024},"suppliedKeys":material.keys,"deterministicArtifacts":{"actionIdentityBytesBase64":b64(&material.action_bytes),"actionEnvelopeBytesBase64":b64(&material.action_envelope),"controlRequestBytesBase64":b64(&material.control_bytes),"witnessPayloadBytesBase64":b64(&canonical(&material.witness)),"witnessEnvelopeBytesBase64":b64(&material.witness_envelope),"freshnessPayloadBytesBase64":b64(&canonical(&material.freshness)),"freshnessEnvelopeBytesBase64":b64(&material.freshness_envelope),"commandBundleBytesBase64":b64(&material.bundle_bytes)},"normalizedCommandChain":normalized_chain,"deathAttempts":[{"attempt":0,"outerBytesBase64":b64(&death0),"proofBytesBase64":b64(&proof0)},{"attempt":1,"outerBytesBase64":b64(&death1),"proofBytesBase64":b64(&proof1)},{"attempt":2,"outerBytesBase64":b64(&death2),"proofBytesBase64":b64(&proof2)}],"replacement":{"payloadBytesBase64":b64(&replacement_payload),"envelopeBytesBase64":b64(&replacement_envelope)},"abortCuts":{"proofBearingAbortedPayloadBytesBase64":b64(&aborted_bytes),"crashBeforeTerminalAbandonedPayloadBytesBase64":b64(&abandoned_bytes)},"rejection":rejection_vector,"abandonment":abandonment_vector,"runtimeActualChainAttested":true,"designBlockedDeferred":["atomic enrollment/activation/supersession lifecycle field tables","NoHandlerArmed abort terminal handlerIdentity field table","recovery kind-specific targetIdentity union","recovery kind-specific intendedLegalDisposition union","recovery kind-specific operationParameters union","recovery normalized plan/intent/completion/inventory/seal/readiness corpus"]});
    self_test_role_plan(&bundle_digest);
    corpus
}
fn self_test_role_plan(bundle_digest: &str) {
    let declarations = SemanticSlotPlan::declared(bundle_digest);
    let bindings = [
        (format!("journal:{EPISODE_JOURNAL_ID}"), "1", "11"),
        (format!("journal:{COMMAND_JOURNAL_ID}"), "1", "12"),
        (format!("journal:{AUDIT_JOURNAL_ID}"), "1", "13"),
        (format!("content:command-bundle:{bundle_digest}"), "1", "14"),
        (
            format!("content-parent:command-bundle:{bundle_digest}"),
            "1",
            "15",
        ),
    ];
    let mut forward = declarations.clone();
    for (role, dev, ino) in &bindings {
        forward.bind(role, dev, ino).expect("forward bind");
    }
    forward.validate_complete().expect("forward complete");
    let mut reverse = declarations.clone();
    for (role, dev, ino) in bindings.iter().rev() {
        reverse.bind(role, dev, ino).expect("reverse bind");
    }
    reverse.validate_complete().expect("reverse complete");
    assert_eq!(
        canonical(&forward.projection()),
        canonical(&reverse.projection())
    );
    let mut same_role = declarations.clone();
    same_role.bind(&bindings[0].0, "1", "11").expect("first");
    assert!(same_role.bind(&bindings[0].0, "1", "11").is_err());
    let mut different_tuple = declarations.clone();
    different_tuple
        .bind(&bindings[0].0, "1", "11")
        .expect("first");
    assert!(different_tuple.bind(&bindings[0].0, "1", "99").is_err());
    let mut missing = declarations.clone();
    for (role, dev, ino) in &bindings[..bindings.len() - 1] {
        missing.bind(role, dev, ino).expect("partial bind");
    }
    assert!(missing.validate_complete().is_err());
    let mut alias = declarations;
    alias.bind(&bindings[0].0, "1", "11").expect("first");
    assert!(alias.bind(&bindings[1].0, "1", "11").is_err());
}
fn main() {
    let corpus = generate();
    let bytes = format!(
        "{}\n",
        serde_json::to_string_pretty(&corpus).expect("pretty corpus")
    );
    if std::env::args().any(|argument| argument == "--stdout") {
        print!("{bytes}");
    } else {
        let output = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/chaos-wire/aimock-authority.v3.normalized.json");
        std::fs::write(&output, bytes).expect("write fixture");
        println!("{}", output.display());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semantic_role_projection_is_permutation_stable_and_bijective() {
        self_test_role_plan(&"a".repeat(64));
    }
}
