
fn ead_test_pointer_value(
    pointer: &AdmissionRecordPointerV2,
    _record: &EadTestAdmissionRecord,
) -> Value {
    json!({
        "recordSha256": hex::encode(pointer.record_sha256.0),
        "receipt": pointer.receipt,
        "head": pointer.head,
        "position": pointer.position,
    })
}

struct EadVectorTestFixture {
    frames: Vec<AccumulatedBootstrapFrame>,
    digests: Vec<String>,
    post_append_carriers: Vec<AccumulatedBootstrapFrame>,
    hello: AccumulatedBootstrapFrame,
    verifier_signing_key: SigningKey,
    verifier_key: TrustedBootstrapKey,
    host_witness_signing_key: SigningKey,
    host_witness_key: TrustedBootstrapKey,
    admission_signer_key: TrustedBootstrapKey,
    replay: VerifiedAdmissionAuthorityReplay,
    pre_marker_bundle_frame_sha256: Sha256,
    pre_marker_bundle: PreMarkerAuthorityBundleV2,
}

impl EadVectorTestFixture {
    fn selected(&self) -> UnverifiedBootstrapEadVectors<'_> {
        UnverifiedBootstrapEadVectors {
            frames: self.frames.iter().collect(),
            digests: self.digests.clone(),
            post_append_carriers: self.post_append_carriers.iter().collect(),
            hello: Some(&self.hello),
        }
    }

    fn signer_keys(&self) -> BootstrapEadSignerKeys<'_> {
        BootstrapEadSignerKeys {
            verifier: &self.verifier_key,
            host_witness: &self.host_witness_key,
            admission_signer: &self.admission_signer_key,
        }
    }

    fn verdict(&self) -> BootstrapEadVectorVerdict {
        bootstrap_ead_vector_verdict(
            self.selected(),
            &self.signer_keys(),
            &self.replay,
            &self.pre_marker_bundle_frame_sha256,
            &self.pre_marker_bundle,
        )
    }

    fn sync_frame(&mut self, index: usize) {
        let frame = &mut self.frames[index];
        frame.payload_bytes = canonical(&frame.payload);
        frame.payload_sha256 = digest(&frame.payload_bytes);
        self.digests[index] = frame.payload_sha256.clone();
    }

    fn resign_detached(&mut self, index: usize) {
        let cut = BootstrapEadCut::ALL[index];
        ead_test_resign_detached(
            &mut self.frames[index].payload,
            cut,
            &self.verifier_signing_key,
            &self.verifier_key,
            &self.host_witness_signing_key,
            &self.host_witness_key,
        );
        self.sync_frame(index);
    }
}

fn ead_vector_test_fixture() -> EadVectorTestFixture {
    ead_vector_test_fixture_with_t9_admission_head(None)
}

fn ead_vector_test_fixture_with_t9_admission_head(
    t9_admission_head: Option<&str>,
) -> EadVectorTestFixture {
    let verifier_signing_key = ead_test_signing_key(31);
    let verifier_key = ead_test_trusted_key(
        &verifier_signing_key,
        "ExecutorAdmissionVerifier",
        "ead-verifier",
    );
    let host_witness_signing_key = ead_test_signing_key(32);
    let host_witness_key =
        ead_test_trusted_key(&host_witness_signing_key, "HostWitness", "ead-host-witness");
    let admission_signer_signing_key = ead_test_signing_key(33);
    let admission_signer_key = ead_test_trusted_key(
        &admission_signer_signing_key,
        "AdmissionSigner",
        "ead-admission-signer",
    );
    let marker_fixture = PreMarkerAuthorityTestFixture::new();
    let marker_frame = marker_fixture.frame();
    let (pre_marker_bundle, _) = marker_fixture.verify().expect("valid pre-marker bundle");
    let pre_marker_bundle_frame_sha256 = Sha256(
        hex::decode(marker_frame.payload_sha256)
            .expect("pre-marker frame digest hex")
            .try_into()
            .expect("pre-marker frame digest length"),
    );

    let mut payloads = Vec::new();
    for cut in BootstrapEadCut::ALL {
        let wrapper = ead_test_wrapper(cut);
        let bytes = BASE64
            .decode(
                wrapper["payloadBase64"]
                    .as_str()
                    .expect("EAD fixture payload"),
            )
            .expect("EAD fixture payload base64");
        let mut payload: Value = serde_json::from_slice(&bytes).expect("EAD fixture JSON");
        if cut == BootstrapEadCut::T0
            || cut == BootstrapEadCut::T3
            || cut == BootstrapEadCut::T8
            || cut == BootstrapEadCut::T11
        {
            payload["verifierAuthority"]["subjectKey"] = json!({
                "role": verifier_key.role,
                "keyId": verifier_key.key_id,
                "spkiDerBase64": BASE64.encode(&verifier_key.spki_der),
                "spkiSha256": verifier_key.spki_sha256,
                "algorithm": verifier_key.algorithm,
            });
        }
        if cut == BootstrapEadCut::T1 {
            payload["hostAuthority"]["subjectKey"] = json!({
                "role": host_witness_key.role,
                "keyId": host_witness_key.key_id,
                "spkiDerBase64": BASE64.encode(&host_witness_key.spki_der),
                "spkiSha256": host_witness_key.spki_sha256,
                "algorithm": host_witness_key.algorithm,
            });
        }
        ead_test_resign_detached(
            &mut payload,
            cut,
            &verifier_signing_key,
            &verifier_key,
            &host_witness_signing_key,
            &host_witness_key,
        );
        payloads.push(payload);
    }
    let pointer_value = |pointer: &AdmissionRecordPointerV2,
                         record: &EadTestAdmissionRecord| {
        ead_test_pointer_value(pointer, record)
    };
    let t2_pointer = &mut payloads[2]["admission"]["preMarker"];
    *t2_pointer = pre_marker_bundle
        .ead_pre_marker_pointer(&hex::encode(pre_marker_bundle_frame_sha256.0));
    ead_test_recipe_digest(&mut payloads[2], BootstrapEadCut::T2);
    // Override T9's admissionHeadSha256 (when a test asks) before T9 is signed and its
    // receipt and carrier are built, so a mismatching head still passes every other check.
    payloads[9]["admissionHeadSha256"] = t9_admission_head.map_or_else(
        || payloads[2]["admission"]["preMarker"]["admissionHeadSha256"].clone(),
        |head| Value::String(head.to_owned()),
    );

    let authority_cuts = [
        BootstrapEadCut::T2,
        BootstrapEadCut::T4,
        BootstrapEadCut::T5,
        BootstrapEadCut::T6,
        BootstrapEadCut::T9,
        BootstrapEadCut::T12,
    ];
    let mut records = Vec::new();
    let mut pointers = Vec::new();
    for cut in authority_cuts {
        let index = BootstrapEadCut::ALL
            .iter()
            .position(|candidate| *candidate == cut)
            .expect("authority cut index");
        let mut recipe = payloads[index].clone();
        if cut == BootstrapEadCut::T12 {
            let lifecycle_bytes = BASE64
                .decode(
                    recipe["declaredLifecycle"]["bytesBase64"]
                        .as_str()
                        .expect("T12 lifecycle wrapper bytes"),
                )
                .expect("T12 lifecycle wrapper Base64");
            let mut lifecycle: Value =
                serde_json::from_slice(&lifecycle_bytes).expect("T12 lifecycle wrapper JSON");
            lifecycle["campaignId"] = recipe["campaign"]["campaignId"].clone();
            lifecycle["admissionHeadSha256"] = recipe["admissionHeadSha256"].clone();
            let mut admitted = lifecycle["entries"][0].clone();
            admitted["state"] = Value::String("CampaignAdmitted".to_owned());
            admitted["eadEvidenceSha256"] = recipe["eadEvidenceSha256"].clone();
            admitted["position"]["sequence"] = Value::from(1);
            admitted["position"]["offset"] = Value::from(1);
            admitted["position"]["recordSha256"] = Value::String("b".repeat(64));
            lifecycle["entries"]
                .as_array_mut()
                .expect("T12 lifecycle entries")
                .push(admitted);
            let lifecycle_bytes = canonical(&lifecycle);
            recipe["declaredLifecycle"] = json!({
                "schemaVersion": "chaos.canonical-bytes/v2",
                "schemaId": "chaos.campaign-lifecycle/v1",
                "encoding": "CanonicalJson",
                "bytesBase64": BASE64.encode(&lifecycle_bytes),
                "byteLength": lifecycle_bytes.len(),
                "sha256": digest(&lifecycle_bytes),
            });
        }
        if matches!(
            cut,
            BootstrapEadCut::T4 | BootstrapEadCut::T5 | BootstrapEadCut::T6
        ) {
            recipe = serde_json::from_str(match cut {
                BootstrapEadCut::T4 => CREDENTIAL_LEASE_ISSUED_RECIPE_FIXTURE,
                BootstrapEadCut::T5 => CREDENTIAL_LEASE_CONSUMED_RECIPE_FIXTURE,
                BootstrapEadCut::T6 => CREDENTIAL_RECEIVE_RELEASED_RECIPE_FIXTURE,
                _ => unreachable!(),
            })
            .expect("authority recipe fixture JSON");
        }
        ead_test_recipe_digest(&mut recipe, cut);
        if !matches!(
            cut,
            BootstrapEadCut::T4 | BootstrapEadCut::T5 | BootstrapEadCut::T6
        ) {
            payloads[index] = recipe.clone();
        }
        let (signing_key, trusted_key) =
            if matches!(cut, BootstrapEadCut::T2 | BootstrapEadCut::T12) {
                (&admission_signer_signing_key, &admission_signer_key)
            } else {
                (&verifier_signing_key, &verifier_key)
            };
        let (pointer, record) = ead_test_signed_record(cut, &recipe, signing_key, trusted_key);
        pointers.push((cut, pointer_value(&pointer, &record)));
        records.push(record);
    }
    for (cut, pointer) in &pointers {
        match cut {
            BootstrapEadCut::T2 => {
                payloads[3]["epochAdmission"] = pointer.clone();
                ead_test_resign_detached(
                    &mut payloads[3],
                    BootstrapEadCut::T3,
                    &verifier_signing_key,
                    &verifier_key,
                    &host_witness_signing_key,
                    &host_witness_key,
                );
            }
            BootstrapEadCut::T4 | BootstrapEadCut::T5 | BootstrapEadCut::T6 => {
                let index = BootstrapEadCut::ALL
                    .iter()
                    .position(|candidate| *candidate == *cut)
                    .expect("authority cut index");
                let record_sha256 = pointer["recordSha256"]
                    .as_str()
                    .expect("authority record digest");
                let record = records
                    .iter()
                    .find(|record| hex::encode(record.record_sha256.0) == record_sha256)
                    .expect("authority record bytes");
                payloads[index]["authorityRecord"] =
                    serde_json::from_slice(&record.bytes).expect("authority record JSON");
                ead_test_sync_digest(&mut payloads[index], *cut);
            }
            BootstrapEadCut::T9 => {
                payloads[10]["durableDecision"] = pointer.clone();
                ead_test_resign_detached(
                    &mut payloads[10],
                    BootstrapEadCut::T11,
                    &verifier_signing_key,
                    &verifier_key,
                    &host_witness_signing_key,
                    &host_witness_key,
                );
            }
            BootstrapEadCut::T12 => {}
            _ => unreachable!(),
        }
    }
    ead_test_recipe_digest(&mut payloads[9], BootstrapEadCut::T9);
    ead_test_recipe_digest(&mut payloads[11], BootstrapEadCut::T12);

    let mut hello_payload = json!({"campaignAdmitted": null});
    let t12_pointer = pointers
        .iter()
        .find(|(cut, _)| *cut == BootstrapEadCut::T12)
        .expect("T12 pointer")
        .1
        .clone();
    hello_payload["campaignAdmitted"] = t12_pointer;
    let hello_bytes = canonical(&hello_payload);
    let hello = AccumulatedBootstrapFrame {
        frame_kind: "PreLockSessionHello".to_owned(),
        registration_id: "schema.pre-lock-session-hello".to_owned(),
        schema_id: "chaos.pre-lock-session-hello/v2".to_owned(),
        encoding: "CanonicalJson".to_owned(),
        frame_bytes: Vec::new(),
        payload_sha256: digest(&hello_bytes),
        payload_bytes: hello_bytes,
        payload: hello_payload,
    };
    let frames = BootstrapEadCut::ALL
        .into_iter()
        .zip(payloads)
        .map(|(cut, payload)| ead_test_frame(cut, payload))
        .collect::<Vec<_>>();
    let digests = frames
        .iter()
        .map(|frame| frame.payload_sha256.clone())
        .collect();
    let post_append_carriers = records
        .iter()
        .filter(|record| {
            matches!(
                record.cut,
                BootstrapEadCut::T2 | BootstrapEadCut::T9 | BootstrapEadCut::T12
            )
        })
        .map(|record| {
            let mut framed_bytes = record.signed_frame_bytes.clone();
            framed_bytes.push(b'\n');
            let carrier = json!({
                "schemaVersion": "chaos.canonical-bytes/v2",
                "schemaId": "chaos.admission-authority-record/v2",
                "encoding": "CanonicalJson",
                "bytesBase64": BASE64.encode(&framed_bytes),
                "byteLength": framed_bytes.len(),
                "sha256": digest(&framed_bytes),
            });
            let payload_bytes = canonical(&carrier);
            AccumulatedBootstrapFrame {
                frame_kind: "PostAppendAcceptanceCarrier".to_owned(),
                registration_id: "wire.post-append-acceptance-carrier".to_owned(),
                schema_id: "chaos.canonical-bytes/v2".to_owned(),
                encoding: "CanonicalJson".to_owned(),
                frame_bytes: Vec::new(),
                payload_sha256: digest(&payload_bytes),
                payload_bytes,
                payload: carrier,
            }
        })
        .collect();
    let retained_records_by_sha256 = records
        .into_iter()
        .map(|record| {
            (
                hex::encode(record.record_sha256.0),
                vec![RetainedAdmissionAuthorityRecord {
                    record_bytes: record.bytes,
                    receipt: record.receipt,
                    head: record.head,
                    position: record.position,
                }],
            )
        })
        .collect();
    let replay = VerifiedAdmissionAuthorityReplay {
        current_receipt: Value::Null,
        current_head: Value::Null,
        latest_fence_term: 7,
        retained_records_by_sha256,
    };
    EadVectorTestFixture {
        frames,
        digests,
        post_append_carriers,
        hello,
        verifier_signing_key,
        verifier_key,
        host_witness_signing_key,
        host_witness_key,
        admission_signer_key,
        replay,
        pre_marker_bundle_frame_sha256,
        pre_marker_bundle,
    }
}

fn assert_ead_post_append_carrier_fail_before(carrier_index: usize) {
    let mut fixture = ead_vector_test_fixture();
    fixture.post_append_carriers[carrier_index].payload["bytesBase64"] =
        Value::String(BASE64.encode(b"wrong framed admission record\n"));
    assert_eq!(
        fixture.verdict(),
        BootstrapEadVectorVerdict::Rejected(
            BootstrapEadVectorRejectionCode::PostAppendCarrierInvalid
        ),
    );
}
