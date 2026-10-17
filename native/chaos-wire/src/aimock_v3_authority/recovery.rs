use super::*;

pub(super) fn operation_append_expectation(operation: &Value) -> Option<&Value> {
    [
        "resolvedAppendExpectation",
        "appendExpectation",
        "reconstructedReferenceAppend",
        "reconciliationAppend",
    ]
    .iter()
    .find_map(|name| operation.get(*name).filter(|value| !value.is_null()))
    .or_else(|| {
        operation.get("targetIdentity").and_then(|target| {
            [
                "resolvedAppendExpectation",
                "appendExpectation",
                "reconstructedReferenceAppend",
                "reconciliationAppend",
            ]
            .iter()
            .find_map(|name| target.get(*name).filter(|value| !value.is_null()))
        })
    })
}

pub(super) fn verify_recovery_append_route(
    kind: &str,
    expectation: &Value,
    operation: &Value,
) -> Result<(), WireError> {
    let (journal, allowed_schemas): (&str, &[V3Schema]) = match kind {
        "CompletePreparedT1" => (EPISODE_JOURNAL_ID, &[V3Schema::CommandApplied]),
        "AbandonPreparedCommand" => (AUDIT_JOURNAL_ID, &[V3Schema::CommandPreparationAbandoned]),
        "RepairCommandCommittedT2" => (COMMAND_JOURNAL_ID, &[V3Schema::CommandCommitted]),
        "RepairAttestationStoredT3" => (COMMAND_JOURNAL_ID, &[V3Schema::AttestationStored]),
        "TerminalizePreDeliveryEpisode" | "TerminalizeAuthorizedAbortCrash" => {
            (EPISODE_JOURNAL_ID, &[V3Schema::Abandoned])
        }
        "TerminalizeDeliveryAmbiguous" => (EPISODE_JOURNAL_ID, &[V3Schema::DeliveryAmbiguous]),
        "CloseHandlerAttempt" => (
            AUDIT_JOURNAL_ID,
            &[V3Schema::HandlerClosed, V3Schema::ClientDeathAttested],
        ),
        "AppendEpisodeBoundary" => (EPISODE_JOURNAL_ID, &[V3Schema::EpisodeBoundary]),
        "ReconcileIngressAuditReference" => (AUDIT_JOURNAL_ID, &[V3Schema::IngressAuditReference]),
        "ReconcileRejectedNonceBurn" => (AUDIT_JOURNAL_ID, &[V3Schema::CommandRejected]),
        "ReconcileAbandonedNonceReservation" => {
            (AUDIT_JOURNAL_ID, &[V3Schema::CommandPreparationAbandoned])
        }
        "ReconcileIncompleteRecoveryArtifact" => {
            (AUDIT_JOURNAL_ID, &[V3Schema::HistoricalRecoveryReconciled])
        }
        _ => {
            return Err(failure(
                "journal repair kind is outside the exact append roster",
            ));
        }
    };
    let schema = V3Schema::from_version(text(expectation, "payloadSchemaVersion")?)
        .ok_or_else(|| failure("repair append schema is outside the v3 roster"))?;
    if text(expectation, "journalId")? != journal || !allowed_schemas.contains(&schema) {
        return Err(failure("repair append journal/schema route drift"));
    }
    let target = field(operation, "targetIdentity")?;
    let expected_plan_value = match kind {
        "RepairCommandCommittedT2" | "RepairAttestationStoredT3" => {
            let historical = field(operation, "appendExpectation")?;
            let resolved = field(operation, "resolvedAppendExpectation")?;
            if historical.is_null() == resolved.is_null() {
                return Err(failure("T2/T3 operation append mode xor drift"));
            }
            if historical.is_null() {
                None
            } else {
                let name = "historicalAppendExpectation";
                Some(field(target, name)?)
            }
        }
        "ReconcileIngressAuditReference" => Some(field(target, "reconstructedReferenceAppend")?),
        "ReconcileIncompleteRecoveryArtifact" => Some(field(target, "reconciliationAppend")?),
        _ => Some(field(target, "appendExpectation")?),
    };
    if let Some(expected) = expected_plan_value
        && expected != expectation
    {
        return Err(failure(
            "repair operation append expectation differs from the indexed target",
        ));
    }
    Ok(())
}

pub(super) fn verify_resolved_dependency(
    planned: &Value,
    resolved: &Value,
    actual_receipt: &StoreAppendReceipt,
) -> Result<(), WireError> {
    for name in [
        "producerRepairId",
        "producerKind",
        "producerDispositionTag",
        "consumerJournalId",
    ] {
        if field(planned, name)? != field(resolved, name)? {
            return Err(failure("resolved dependency differs from its planned edge"));
        }
    }
    if field(resolved, "actualProducerReceipt")? != &actual_receipt.to_embedded_value() {
        return Err(failure(
            "resolved dependency does not bind the producer effect receipt",
        ));
    }
    Ok(())
}

pub(super) fn verify_dependent_transaction_materialization(
    kind: &str,
    operation: &Value,
    expectation: &Value,
    journals: &StoreJournals,
) -> Result<(), WireError> {
    if !matches!(
        kind,
        "RepairCommandCommittedT2" | "RepairAttestationStoredT3"
    ) {
        return Ok(());
    }
    let resolved = field(operation, "resolvedDependency")?;
    let target = field(operation, "targetIdentity")?;
    if resolved.is_null() {
        let (operation_identity, target_identity) = match kind {
            "RepairCommandCommittedT2" => (
                field(operation, "appliedT1Identity")?,
                field(target, "historicalAppliedT1")?,
            ),
            "RepairAttestationStoredT3" => (
                field(operation, "committedT2Identity")?,
                field(target, "historicalCommittedT2")?,
            ),
            _ => return Err(failure("historical transaction mode used by another kind")),
        };
        if operation_identity != target_identity || target_identity.is_null() {
            return Err(failure("historical T2/T3 operation identity drift"));
        }
        return Ok(());
    }
    let producer_receipt = field(resolved, "actualProducerReceipt")?;
    let payload = decode(
        field(expectation, "payloadBytes")?,
        "bytesBase64",
        16 * 1024 * 1024,
    )?;
    match kind {
        "RepairCommandCommittedT2" => {
            let value = parse_v3_artifact_for_parity(&payload, V3Schema::CommandCommitted)?;
            let identity = field(operation, "appliedT1Identity")?;
            if field(identity, "preparedIdentity")? != field(target, "preparedIdentity")?
                || field(identity, "actualT1Receipt")? != producer_receipt
                || field(&value, "committedT1Receipt")? != producer_receipt
            {
                return Err(failure(
                    "dependent T2 materialization receipt/identity drift",
                ));
            }
            let prepared = field(target, "preparedIdentity")?;
            for (payload_field, prepared_field) in [
                ("preparationId", "preparationId"),
                ("commandBundleSha256", "commandBundleSha256"),
                ("armCommandBundleSha256", "armCommandBundleSha256"),
                ("armT0PublicationReceipt", "armT0PublicationReceipt"),
                ("nonce", "nonce"),
                ("acceptedOrdinal", "prospectiveAcceptedOrdinal"),
                ("episode", "episode"),
                ("operation", "operation"),
                ("preparationReceipt", "p0Receipt"),
            ] {
                if field(&value, payload_field)? != field(prepared, prepared_field)? {
                    return Err(failure("dependent T2 fixed historical projection drift"));
                }
            }
            let response = field(prepared, "responseScriptIdentity")?;
            for name in [
                "responseScriptSha256",
                "responseScriptByteLength",
                "responseContentType",
                "responseStatus",
            ] {
                if field(&value, name)? != field(response, name)? {
                    return Err(failure("dependent T2 response projection drift"));
                }
            }
        }
        "RepairAttestationStoredT3" => {
            let value = parse_v3_artifact_for_parity(&payload, V3Schema::AttestationStored)?;
            let identity = field(operation, "committedT2Identity")?;
            let actual_t2 = field(identity, "actualT2Receipt")?;
            if actual_t2 != producer_receipt
                || field(&value, "commandCommittedT2Receipt")? != producer_receipt
                || field(identity, "materializedT2PayloadBytes")?["sha256"]
                    != producer_receipt["payloadSha256"]
            {
                return Err(failure(
                    "dependent T3 materialization receipt/identity drift",
                ));
            }
            let producer = journals
                .replay(COMMAND_JOURNAL_ID)?
                .frames
                .iter()
                .find(|frame| producer_receipt == &frame.receipt.to_embedded_value())
                .ok_or_else(|| failure("dependent T3 producer payload is absent from replay"))?;
            if producer.schema != V3Schema::CommandCommitted
                || producer.payload
                    != decode(
                        field(identity, "materializedT2PayloadBytes")?,
                        "bytesBase64",
                        16 * 1024 * 1024,
                    )?
            {
                return Err(failure("dependent T3 transitive projection drift"));
            }
            let t2 = &producer.value;
            for name in [
                "preparationId",
                "preparationReceipt",
                "committedT1Receipt",
                "commandBundleSha256",
                "armCommandBundleSha256",
                "armT0PublicationReceipt",
                "responseScriptSha256",
                "responseScriptByteLength",
                "responseContentType",
                "responseStatus",
                "commandRecordSha256",
                "receiverAttestationBase64",
                "receiverAttestationSha256",
                "receiverEnrollmentDigest",
                "processActivationDigest",
                "signingFreshnessLeaseDigest",
                "signingAdmissionHeadDigest",
                "nonce",
                "acceptedOrdinal",
                "episode",
                "operation",
                "resultBytesBase64",
                "resultSha256",
                "resultStatus",
            ] {
                if field(&value, name)? != field(t2, name)? {
                    return Err(failure("dependent T3 fixed historical projection drift"));
                }
            }
        }
        _ => {
            return Err(failure(
                "resolved dependency used by a non-dependent repair",
            ));
        }
    }
    Ok(())
}

impl RecoveryPlan {
    pub(super) fn parse(bytes: &[u8]) -> Result<Self, WireError> {
        let value = parse_v3_artifact_for_parity(bytes, V3Schema::RecoveryPlan)?;
        let mut seen = BTreeMap::<String, (String, String)>::new();
        let mut consumers = BTreeSet::new();
        let mut repairs = Vec::new();
        for element in field(&value, "orderedIntents")?
            .as_array()
            .ok_or_else(|| failure("orderedIntents must be an array"))?
        {
            let repair_id = text(element, "repairId")?.to_owned();
            let kind = text(element, "kind")?.to_owned();
            if seen.contains_key(&repair_id) {
                return Err(failure("recovery plan repeats a repair ID"));
            }
            let disposition_tag = text(field(element, "intendedLegalDisposition")?, "tag")?;
            let dependency = field(element, "plannedDependency")?
                .as_object()
                .map(|dependency| {
                    let producer = dependency
                        .get("producerRepairId")
                        .and_then(Value::as_str)
                        .ok_or_else(|| failure("planned dependency lacks producerRepairId"))?;
                    let (producer_kind, producer_disposition) =
                        seen.get(producer).ok_or_else(|| {
                            failure("recovery dependency is forward, cyclic, or missing")
                        })?;
                    if dependency.get("producerKind").and_then(Value::as_str)
                        != Some(producer_kind.as_str())
                        || dependency
                            .get("producerDispositionTag")
                            .and_then(Value::as_str)
                            != Some(producer_disposition)
                    {
                        return Err(failure("recovery dependency producer identity drift"));
                    }
                    if !consumers.insert(producer.to_owned()) {
                        return Err(failure("recovery producer has duplicate dependency edges"));
                    }
                    Ok(producer.to_owned())
                })
                .transpose()?;
            seen.insert(
                repair_id.clone(),
                (kind.clone(), disposition_tag.to_owned()),
            );
            repairs.push(PlannedRepair {
                repair_id,
                kind,
                element: element.clone(),
                dependency,
            });
        }
        Ok(Self {
            bytes: bytes.to_vec(),
            value,
            repairs,
        })
    }

    pub(super) fn assert_initial_cut(
        &self,
        journals: &StoreJournals,
        lifecycle: &ReplayedLifecycle,
        roots: &VerifiedAuthorityAnchors,
    ) -> Result<(), WireError> {
        let enrollment = lifecycle
            .enrollment
            .as_ref()
            .ok_or_else(|| failure("recovery plan lacks current enrollment"))?;
        let activation = lifecycle
            .activation
            .as_ref()
            .ok_or_else(|| failure("recovery plan lacks current activation"))?;
        if text(&self.value, "campaignId")? != roots.campaign_id()
            || text(&self.value, "pvcUid")? != roots.pvc_uid()
            || text(&self.value, "volumeHandle")? != roots.volume_handle()
            || canonical_decimal(text(&self.value, "volumeGeneration")?, "volumeGeneration")?
                != roots.volume_generation()
            || text(&self.value, "volumeEnrollmentHeadDigest")?
                != roots.volume_enrollment_head_digest()
            || text(&self.value, "newReceiverEnrollmentDigest")? != digest(&enrollment.0)
            || text(&self.value, "newProcessActivationDigest")? != digest(&activation.0)
        {
            return Err(failure(
                "recovery plan authority, campaign, or volume cut drift",
            ));
        }
        for (field_name, journal_id) in [
            ("preRecoveryAuthorityHead", AUTHORITY_JOURNAL_ID),
            ("preRecoveryEpisodesHead", EPISODE_JOURNAL_ID),
            ("preRecoveryCommandsHead", COMMAND_JOURNAL_ID),
            ("preRecoveryAuditHead", AUDIT_JOURNAL_ID),
        ] {
            verify_journal_head_binding(
                field(&self.value, field_name)?,
                journal_id,
                journals.replay(journal_id)?.latest_receipt(),
            )?;
        }
        let replay_payload = &lifecycle
            .store_replay
            .as_ref()
            .ok_or_else(|| failure("recovery plan lacks Store replay receipt"))?
            .payload;
        for (plan_field, replay_field) in [
            (
                "preRecoveryImmutableBundleInventoryRoot",
                "immutableBundleRoot",
            ),
            ("preRecoveryIngressBodyInventoryRoot", "ingressBodyRoot"),
            (
                "preRecoveryHandlerClosureInventoryRoot",
                "handlerClosureRoot",
            ),
            (
                "preRecoveryEpisodeBoundaryInventoryRoot",
                "episodeBoundaryRoot",
            ),
        ] {
            if field(&self.value, plan_field)? != field(replay_payload, replay_field)? {
                return Err(failure("recovery plan pre-recovery root drift"));
            }
        }
        Ok(())
    }
}

impl RecoveryExecution {
    pub(super) fn append_plan(
        plan: RecoveryPlan,
        journals: &mut StoreJournals,
    ) -> Result<Self, WireError> {
        let receipt = journals.append(AUDIT_JOURNAL_ID, &plan.bytes, V3Schema::RecoveryPlan)?;
        Ok(Self {
            plan,
            plan_receipt: receipt,
            next_repair: 0,
            completed_effect_receipts: BTreeMap::new(),
            completion_receipts: Vec::new(),
            completion_entries: Vec::new(),
            inventories: BTreeMap::new(),
            poisoned: false,
        })
    }

    pub(super) fn validate_intent(&self, bytes: &[u8]) -> Result<Value, WireError> {
        if self.poisoned {
            return Err(failure("recovery execution is poisoned"));
        }
        let intent = parse_v3_artifact_for_parity(bytes, V3Schema::RepairIntent)?;
        let planned = self
            .plan
            .repairs
            .get(self.next_repair)
            .ok_or_else(|| failure("repair intent appears after the complete plan"))?;
        if field(&intent, "recoveryPlanReceipt")? != &self.plan_receipt.to_embedded_value()
            || text(&intent, "planId")? != text(&self.plan.value, "planId")?
            || text(&intent, "repairId")? != planned.repair_id
            || text(&intent, "kind")? != planned.kind
        {
            return Err(failure(
                "repair intent does not identify the current plan element",
            ));
        }
        for name in [
            "repairId",
            "kind",
            "targetIdentity",
            "expectedPriorReceipt",
            "plannedDependency",
            "expectedHead",
            "observedTargetBytesSha256",
            "intendedLegalDisposition",
        ] {
            if field(&intent, name)? != field(&planned.element, name)? {
                return Err(failure(
                    "repair intent differs from its canonical plan element",
                ));
            }
        }
        match &planned.dependency {
            Some(producer) => {
                let receipt = self
                    .completed_effect_receipts
                    .get(producer)
                    .ok_or_else(|| {
                        failure("dependent repair intent precedes producer Applied completion")
                    })?;
                verify_resolved_dependency(
                    field(&planned.element, "plannedDependency")?,
                    field(&intent, "resolvedDependency")?,
                    receipt,
                )?;
            }
            None if !field(&intent, "resolvedDependency")?.is_null() => {
                return Err(failure("independent repair carries a resolved dependency"));
            }
            None => {}
        }
        Ok(intent)
    }

    pub(super) fn execute_intent(
        &mut self,
        bytes: &[u8],
        journals: &mut StoreJournals,
        directories: &FixedDirectoryCapabilities,
        process_activation_digest: &str,
        lifecycle: &ReplayedLifecycle,
        roots: &VerifiedAuthorityAnchors,
    ) -> Result<PerformedRepair, WireError> {
        let result = self.execute_intent_once(
            bytes,
            journals,
            directories,
            process_activation_digest,
            lifecycle,
            roots,
        );
        if result.is_err() {
            self.poisoned = true;
        }
        result
    }

    pub(super) fn execute_intent_once(
        &self,
        bytes: &[u8],
        journals: &mut StoreJournals,
        directories: &FixedDirectoryCapabilities,
        process_activation_digest: &str,
        lifecycle: &ReplayedLifecycle,
        roots: &VerifiedAuthorityAnchors,
    ) -> Result<PerformedRepair, WireError> {
        let intent = self.validate_intent(bytes)?;
        let planned = self
            .plan
            .repairs
            .get(self.next_repair)
            .ok_or_else(|| failure("repair intent appears after the complete plan"))?;
        let operation = field(&intent, "operationParameters")?;
        let effect_class = text(operation, "effectClass")?;
        if matches!(effect_class, "JournalAppend" | "JournalAppendCopyOnly") {
            let expectation = operation_append_expectation(operation)
                .ok_or_else(|| failure("journal repair has no exact append expectation"))?;
            verify_recovery_append_route(&planned.kind, expectation, operation)?;
            verify_dependent_transaction_materialization(
                &planned.kind,
                operation,
                expectation,
                journals,
            )?;
            if planned.kind == "ReconcileIncompleteRecoveryArtifact" {
                verify_historical_reconciliation(
                    operation,
                    expectation,
                    &self.plan,
                    &planned.repair_id,
                    journals,
                    directories,
                )?;
            }
        }
        let intent_receipt = journals.append(AUDIT_JOURNAL_ID, bytes, V3Schema::RepairIntent)?;
        let effect = match effect_class {
            "VerifyOnly" => {
                verify_only_recovery_effect(operation, journals, directories, lifecycle, roots)?;
                None
            }
            "JournalAppend" | "JournalAppendCopyOnly" => {
                let expectation = operation_append_expectation(operation)
                    .ok_or_else(|| failure("journal repair has no exact append expectation"))?;
                Some(PerformedEffect::Journal(PerformedJournalEffect {
                    receipt: journals.append_from_expectation(expectation)?,
                    append_expectation: expectation.clone(),
                }))
            }
            "FilesystemMutation" => Some(PerformedEffect::Filesystem(execute_filesystem_effect(
                operation,
                directories,
                process_activation_digest,
                &planned.repair_id,
            )?)),
            _ => return Err(failure("repair effect class is outside the closed roster")),
        };
        Ok(PerformedRepair {
            repair_id: planned.repair_id.clone(),
            intent_receipt,
            effect,
        })
    }

    pub(super) fn append_completion(
        &mut self,
        bytes: &[u8],
        performed: &PerformedRepair,
        journals: &mut StoreJournals,
    ) -> Result<StoreAppendReceipt, WireError> {
        if self.poisoned {
            return Err(failure("recovery execution is poisoned"));
        }
        let completion = parse_v3_artifact_for_parity(bytes, V3Schema::RepairCompletion)?;
        let planned = self
            .plan
            .repairs
            .get(self.next_repair)
            .ok_or_else(|| failure("repair completion appears after the complete plan"))?;
        if performed.repair_id != planned.repair_id
            || field(&completion, "recoveryPlanReceipt")? != &self.plan_receipt.to_embedded_value()
            || field(&completion, "repairIntentReceipt")?
                != &performed.intent_receipt.to_embedded_value()
            || text(&completion, "repairId")? != planned.repair_id
        {
            return Err(failure(
                "repair completion does not bind its plan and intent",
            ));
        }
        let result = field(&completion, "result")?;
        match (text(result, "tag")?, performed.effect.as_ref()) {
            ("Applied", Some(PerformedEffect::Journal(effect))) => {
                let embedded = result
                    .pointer("/resultingReceipt/storeAppendReceipt")
                    .ok_or_else(|| failure("Applied completion lacks journal effect receipt"))?;
                let append_expectation = result
                    .pointer("/resultingReceipt/appendExpectation")
                    .ok_or_else(|| {
                        failure("Applied completion lacks journal append expectation")
                    })?;
                if embedded != &effect.receipt.to_embedded_value()
                    || append_expectation != &effect.append_expectation
                    || field(result, "resultingDisposition")?
                        != field(&planned.element, "intendedLegalDisposition")?
                    || !field(result, "requiredFsyncReceiptVector")?["items"]
                        .as_array()
                        .is_some_and(Vec::is_empty)
                {
                    return Err(failure(
                        "Applied journal completion differs from the exact effect",
                    ));
                }
                self.completed_effect_receipts
                    .insert(planned.repair_id.clone(), effect.receipt.clone());
            }
            ("Applied", Some(PerformedEffect::Filesystem(effect))) => {
                if field(result, "resultingDisposition")?
                    != field(&planned.element, "intendedLegalDisposition")?
                {
                    return Err(failure(
                        "filesystem completion disposition differs from the plan",
                    ));
                }
                verify_filesystem_completion(result, effect)?;
            }
            ("NoOp", None) => {
                let expected_reason = if planned.kind == "RetainUnreferencedT0" {
                    "ContentAddressedTargetAlreadyDurable"
                } else {
                    "AlreadyAtExactDisposition"
                };
                if text(result, "proofReason")? != expected_reason {
                    return Err(failure("NoOp completion proof reason drift"));
                }
                for (result_field, plan_field) in [
                    ("priorTargetReceipt", "expectedPriorReceipt"),
                    ("priorTargetDigest", "observedTargetBytesSha256"),
                    ("priorTargetHead", "expectedHead"),
                    ("intendedDisposition", "intendedLegalDisposition"),
                ] {
                    if field(result, result_field)? != field(&planned.element, plan_field)? {
                        return Err(failure("NoOp completion proof differs from plan"));
                    }
                }
            }
            ("Applied", None) => {
                return Err(failure("Applied completion has no prior durable effect"));
            }
            ("NoOp", Some(_)) => {
                return Err(failure("NoOp completion cannot hide a performed effect"));
            }
            _ => return Err(failure("unknown repair completion result")),
        }
        let receipt = journals.append(AUDIT_JOURNAL_ID, bytes, V3Schema::RepairCompletion)?;
        let disposition = if text(result, "tag")? == "Applied" {
            field(result, "resultingDisposition")?.clone()
        } else {
            field(result, "intendedDisposition")?.clone()
        };
        self.completion_entries.push(json!({
            "schemaVersion": "chaos.aimock-recovery-nested/v1",
            "tag": "OrderedRepairCompletionEntry",
            "repairId": planned.repair_id.clone(),
            "repairIntentReceipt": performed.intent_receipt.to_embedded_value(),
            "repairCompletionReceipt": receipt.to_embedded_value(),
            "resultingDisposition": disposition,
        }));
        self.completion_receipts.push(receipt.clone());
        self.next_repair += 1;
        Ok(receipt)
    }

    pub(super) fn append_inventory(
        &mut self,
        bytes: &[u8],
        journals: &mut StoreJournals,
        directories: &FixedDirectoryCapabilities,
    ) -> Result<StoreAppendReceipt, WireError> {
        if self.poisoned {
            return Err(failure("recovery execution is poisoned"));
        }
        if self.next_repair != self.plan.repairs.len() {
            return Err(failure(
                "recovery inventory appears before all repairs complete",
            ));
        }
        let inventory = parse_v3_artifact_for_parity(bytes, V3Schema::RecoveryInventory)?;
        if field(&inventory, "recoveryPlanReceipt")? != &self.plan_receipt.to_embedded_value()
            || text(&inventory, "planId")? != text(&self.plan.value, "planId")?
        {
            return Err(failure("recovery inventory does not bind the current plan"));
        }
        let category = text(&inventory, "category")?.to_owned();
        let expected = [
            "ImmutableBundles",
            "IngressBodies",
            "HandlerClosures",
            "EpisodeBoundaries",
        ];
        if expected.get(self.inventories.len()) != Some(&category.as_str()) {
            return Err(failure(
                "recovery inventories are absent, duplicated, or out of order",
            ));
        }
        let items = field(&inventory, "items")?
            .as_array()
            .ok_or_else(|| failure("recovery inventory items must be an array"))?;
        if canonical_decimal(text(&inventory, "itemCount")?, "itemCount")? != items.len() as u64
            || text(&inventory, "itemVectorDigest")?
                != domain_digest(
                    "cortexkit-chaos-aimock-recovery-inventory-items/v1",
                    field(&inventory, "items")?,
                )?
        {
            return Err(failure("recovery inventory count or vector digest drift"));
        }
        let expected_tag = match category.as_str() {
            "ImmutableBundles" => "ImmutableBundleInventoryItem",
            "IngressBodies" => "IngressBodyInventoryItem",
            "HandlerClosures" => "HandlerClosureInventoryItem",
            "EpisodeBoundaries" => "EpisodeBoundaryInventoryItem",
            _ => return Err(failure("unknown recovery inventory category")),
        };
        let mut prior_key: Option<Vec<u8>> = None;
        let mut total = 0_u64;
        for item in items {
            if text(item, "tag")? != expected_tag {
                return Err(failure("inventory item tag/category drift"));
            }
            let key = inventory_item_key(item)?;
            if prior_key.as_ref().is_some_and(|prior| prior >= &key) {
                return Err(failure("inventory items are not uniquely sorted"));
            }
            prior_key = Some(key);
            verify_inventory_item(&category, item, journals, directories)?;
            let length = match category.as_str() {
                "ImmutableBundles" => item.pointer("/bundleContentIdentity/byteLength"),
                "IngressBodies" => item.pointer("/bodyContentIdentity/byteLength"),
                "HandlerClosures" | "EpisodeBoundaries" => item.get("payloadByteLength"),
                _ => None,
            }
            .and_then(Value::as_str)
            .ok_or_else(|| failure("inventory item byte length is absent"))?;
            total = total
                .checked_add(canonical_decimal(length, "inventory item byte length")?)
                .ok_or_else(|| failure("inventory total byte length overflow"))?;
        }
        if canonical_decimal(text(&inventory, "totalByteLength")?, "totalByteLength")? != total {
            return Err(failure("inventory total byte length drift"));
        }
        verify_source_prefix_heads(field(&inventory, "sourceJournalPrefixHeads")?, journals)?;
        let receipt = journals.append(AUDIT_JOURNAL_ID, bytes, V3Schema::RecoveryInventory)?;
        self.inventories
            .insert(category, (receipt.clone(), inventory));
        Ok(receipt)
    }

    pub(super) fn is_complete(&self) -> bool {
        !self.poisoned && self.next_repair == self.plan.repairs.len() && self.inventories.len() == 4
    }
}

pub(super) fn frame_for_receipt<'a>(
    journals: &'a StoreJournals,
    receipt: &Value,
) -> Option<&'a ObservedFrame> {
    journals
        .replay
        .values()
        .flat_map(|replay| &replay.frames)
        .find(|frame| receipt == &frame.receipt.to_embedded_value())
}

pub(super) fn verify_reference_receipts(
    vector: &Value,
    journals: &StoreJournals,
) -> Result<(), WireError> {
    let items = field(vector, "items")?
        .as_array()
        .ok_or_else(|| failure("reference receipt vector must be an array"))?;
    let mut prior: Option<(&str, u64, &str)> = None;
    for receipt in items {
        let frame = frame_for_receipt(journals, receipt)
            .ok_or_else(|| failure("reference receipt is absent from replay"))?;
        let key = (
            frame.receipt.journal_id(),
            canonical_decimal(frame.receipt.sequence(), "reference sequence")?,
            frame.receipt.frame_digest(),
        );
        if prior.is_some_and(|previous| previous >= key) {
            return Err(failure("reference receipt vector is not uniquely sorted"));
        }
        prior = Some(key);
    }
    Ok(())
}

pub(super) fn verify_nonce_evidence(
    target: &Value,
    journals: &StoreJournals,
    projection: NonceEvidenceProjection,
) -> Result<(), WireError> {
    let receipt = field(target, "auditReceipt")?;
    if receipt.is_null() {
        return Err(failure(
            "verify-only nonce evidence lacks its audit receipt",
        ));
    }
    let frame = frame_for_receipt(journals, receipt)
        .ok_or_else(|| failure("nonce evidence receipt is absent from replay"))?;
    if frame.schema != projection.schema || frame.receipt.journal_id() != AUDIT_JOURNAL_ID {
        return Err(failure("nonce evidence receipt schema/journal drift"));
    }
    let request = decode(
        field(target, projection.request_target_field)?,
        "bytesBase64",
        MAX_LIFECYCLE_BYTES,
    )?;
    let result = decode(
        field(target, projection.result_target_field)?,
        "bytesBase64",
        MAX_LIFECYCLE_BYTES,
    )?;
    if decode(
        &frame.value,
        projection.request_payload_field,
        MAX_LIFECYCLE_BYTES,
    )? != request
        || decode(
            &frame.value,
            projection.result_payload_field,
            MAX_LIFECYCLE_BYTES,
        )? != result
        || field(&frame.value, "nonce")? != field(target, "nonce")?
    {
        return Err(failure("nonce evidence exact request/result drift"));
    }
    Ok(())
}

pub(super) fn receipt_sequence(receipt: &Value) -> Result<u64, WireError> {
    canonical_decimal(text(receipt, "sequence")?, "receipt sequence")
}

pub(super) fn expected_receipt_suffix(
    journals: &StoreJournals,
    journal_id: &str,
    after_sequence: u64,
    through_sequence: u64,
) -> Result<Vec<Value>, WireError> {
    if after_sequence > through_sequence {
        return Err(failure("receipt suffix begins after its terminal head"));
    }
    Ok(journals
        .replay(journal_id)?
        .frames
        .iter()
        .filter(|frame| {
            let sequence = frame.receipt.sequence().parse::<u64>().unwrap_or(u64::MAX);
            sequence > after_sequence && sequence <= through_sequence
        })
        .map(|frame| frame.receipt.to_embedded_value())
        .collect())
}

pub(super) fn phase_locator(target: &Value) -> Result<&Value, WireError> {
    match text(target, "historicalPhase")? {
        "PlanOnly" => field(target, "historicalRecoveryPlanReceipt"),
        "IntentWithoutEffect" => field(target, "historicalIntentReceipt"),
        "EffectWithoutCompletion" => {
            let effect = field(target, "historicalEffect")?;
            if text(effect, "tag")? == "HistoricalJournalEffectReceipt"
                && text(field(effect, "resultingReceipt")?, "journalId")? == AUDIT_JOURNAL_ID
            {
                field(effect, "resultingReceipt")
            } else {
                field(target, "historicalIntentReceipt")
            }
        }
        "CompletionWithoutInventories" => field(target, "historicalCompletionReceipt"),
        "InventoriesWithoutSeal" => field(target, "historicalInventoryReceipts")?
            .as_array()
            .and_then(|receipts| receipts.last())
            .ok_or_else(|| failure("historical inventory locator is absent")),
        _ => Err(failure("historical recovery phase is unknown")),
    }
}

pub(super) fn verify_historical_pre_recovery_heads(
    heads: &Value,
    current_plan: &Value,
) -> Result<(), WireError> {
    for (evidence_field, plan_field) in [
        ("authorityHead", "preRecoveryAuthorityHead"),
        ("episodesHead", "preRecoveryEpisodesHead"),
        ("commandsHead", "preRecoveryCommandsHead"),
        ("auditHead", "preRecoveryAuditHead"),
    ] {
        if field(heads, evidence_field)? != field(current_plan, plan_field)? {
            return Err(failure("historical replay pre-recovery head vector drift"));
        }
    }
    Ok(())
}

pub(super) fn verify_filesystem_absence_observation(
    historical_target: &Value,
    directories: &FixedDirectoryCapabilities,
) -> Result<(), WireError> {
    match text(historical_target, "kind")? {
        "ReconcileOrphanTemporary" => {
            let source = field(field(historical_target, "validation")?, "temporaryEntry")?;
            let (role, name, file_role) = entry_parts(source)?;
            if observed_entry(directory_for_role(directories, role)?, name, file_role)? != *source {
                return Err(failure(
                    "historical orphan target changed during absence proof",
                ));
            }
            for destination in ["publicationDestination", "quarantineDestination"] {
                let value = field(historical_target, destination)?;
                if !value.is_null() {
                    let (entry, role, name, file_role) = destination_parts(value)?;
                    if observed_entry(directory_for_role(directories, role)?, name, file_role)?
                        != *entry
                    {
                        return Err(failure(
                            "historical orphan destination changed during absence proof",
                        ));
                    }
                }
            }
        }
        "ReconcileIngressBody" => {
            for destination in ["contentDestination", "quarantineDestination"] {
                let value = field(historical_target, destination)?;
                let (entry, role, name, file_role) = destination_parts(value)?;
                if observed_entry(directory_for_role(directories, role)?, name, file_role)?
                    != *entry
                {
                    return Err(failure(
                        "historical ingress target changed during absence proof",
                    ));
                }
            }
        }
        "ReconcileIngressAuditReference" => {
            let source = field(historical_target, "bodyEntry")?;
            let (role, name, file_role) = entry_parts(source)?;
            if observed_entry(directory_for_role(directories, role)?, name, file_role)? != *source {
                return Err(failure("historical ingress reference body changed"));
            }
            let destination = field(historical_target, "quarantineDestination")?;
            let (entry, role, name, file_role) = destination_parts(destination)?;
            if observed_entry(directory_for_role(directories, role)?, name, file_role)? != *entry {
                return Err(failure("historical ingress quarantine target changed"));
            }
        }
        _ => {
            return Err(failure(
                "historical filesystem absence kind is not supported",
            ));
        }
    }
    Ok(())
}

pub(super) fn verify_historical_replay_evidence(
    payload: &Value,
    historical_intent: Option<&ObservedFrame>,
    current_plan: &Value,
    journals: &StoreJournals,
    directories: &FixedDirectoryCapabilities,
) -> Result<(), WireError> {
    let replay = field(payload, "replayEvidence")?;
    verify_historical_pre_recovery_heads(field(replay, "preRecoveryHeads")?, current_plan)?;
    let locator = field(payload, "historicalArtifactReceipt")?;
    let audit_head = field(current_plan, "preRecoveryAuditHead")?;
    let suffix = expected_receipt_suffix(
        journals,
        AUDIT_JOURNAL_ID,
        receipt_sequence(locator)?,
        canonical_decimal(text(audit_head, "sequence")?, "audit head sequence")?,
    )?;
    if field(replay, "auditSuffixReceipts")? != &Value::Array(suffix.clone()) {
        return Err(failure(
            "historical audit replay suffix is not exact/contiguous",
        ));
    }
    let historical_plan_id = text(payload, "historicalPlanId")?;
    let historical_repair_id = text(payload, "historicalRepairId")?;
    match text(replay, "tag")? {
        "PlanOnlyReplayAbsenceEvidence" => {
            if !field(replay, "matchingIntentReceipt")?.is_null()
                || suffix.iter().any(|receipt| {
                    frame_for_receipt(journals, receipt).is_some_and(|frame| {
                        frame.schema == V3Schema::RepairIntent
                            && frame.value.get("planId").and_then(Value::as_str)
                                == Some(historical_plan_id)
                            && frame.value.get("repairId").and_then(Value::as_str)
                                == Some(historical_repair_id)
                    })
                })
            {
                return Err(failure("historical plan-only intent absence is false"));
            }
        }
        "IntentWithoutEffectReplayAbsenceEvidence" => {
            let intent = historical_intent
                .ok_or_else(|| failure("historical intent replay evidence lacks intent"))?;
            if field(replay, "historicalIntentReceipt")? != &intent.receipt.to_embedded_value()
                || suffix.iter().any(|receipt| {
                    frame_for_receipt(journals, receipt).is_some_and(|frame| {
                        (frame.schema == V3Schema::RepairCompletion
                            && frame.value.get("planId").and_then(Value::as_str)
                                == Some(historical_plan_id)
                            && frame.value.get("repairId").and_then(Value::as_str)
                                == Some(historical_repair_id))
                            || (frame.schema == V3Schema::HistoricalRecoveryReconciled
                                && frame.value.get("historicalPlanId").and_then(Value::as_str)
                                    == Some(historical_plan_id)
                                && frame
                                    .value
                                    .get("historicalRepairId")
                                    .and_then(Value::as_str)
                                    == Some(historical_repair_id))
                    })
                })
            {
                return Err(failure(
                    "historical intent effect/completion absence is false",
                ));
            }
            let operation = field(&intent.value, "operationParameters")?;
            let absence = field(replay, "effectAbsence")?;
            match text(absence, "tag")? {
                "VerifyOnlyEffectAbsenceEvidence" => {
                    if text(operation, "effectClass")? != "VerifyOnly"
                        || text(absence, "operationParametersSha256")?
                            != digest(&canonical(operation))
                    {
                        return Err(failure("historical verify-only absence digest drift"));
                    }
                }
                "JournalAppendEffectAbsenceEvidence" => {
                    let expectation = operation_append_expectation(operation).ok_or_else(|| {
                        failure("historical journal absence lacks append expectation")
                    })?;
                    if text(operation, "effectClass")? != "JournalAppend"
                        || field(absence, "appendExpectation")? != expectation
                        || !field(absence, "matchingEffectReceipt")?.is_null()
                    {
                        return Err(failure("historical journal absence expectation drift"));
                    }
                    let journal_id = text(expectation, "journalId")?;
                    let plan_head = match journal_id {
                        AUTHORITY_JOURNAL_ID => "preRecoveryAuthorityHead",
                        EPISODE_JOURNAL_ID => "preRecoveryEpisodesHead",
                        COMMAND_JOURNAL_ID => "preRecoveryCommandsHead",
                        AUDIT_JOURNAL_ID => "preRecoveryAuditHead",
                        _ => return Err(failure("historical absence journal is unknown")),
                    };
                    if field(absence, "destinationHead")? != field(current_plan, plan_head)? {
                        return Err(failure("historical absence destination head drift"));
                    }
                    let prior = field(expectation, "priorReceipt")?;
                    let prior_sequence = if prior.is_null() {
                        0
                    } else {
                        receipt_sequence(prior)?
                    };
                    let destination_sequence = canonical_decimal(
                        text(field(absence, "destinationHead")?, "sequence")?,
                        "destination head sequence",
                    )?;
                    let destination_suffix = expected_receipt_suffix(
                        journals,
                        journal_id,
                        prior_sequence,
                        destination_sequence,
                    )?;
                    if field(absence, "destinationSuffixReceipts")?
                        != &Value::Array(destination_suffix.clone())
                        || !destination_suffix.is_empty()
                    {
                        return Err(failure(
                            "historical journal expected coordinate is occupied",
                        ));
                    }
                }
                "FilesystemMutationEffectAbsenceEvidence" => {
                    if text(operation, "effectClass")? != "FilesystemMutation" {
                        return Err(failure("historical filesystem absence class drift"));
                    }
                    let target = field(&intent.value, "targetIdentity")?;
                    let planned = canonical(target);
                    if canonical_bytes(field(absence, "plannedTargetIdentityBytes")?)? != planned
                        || canonical_bytes(field(absence, "observedTargetIdentityBytes")?)?
                            != planned
                        || text(absence, "observedTargetIdentitySha256")? != digest(&planned)
                    {
                        return Err(failure("historical filesystem absence bytes drift"));
                    }
                    verify_filesystem_absence_observation(target, directories)?;
                }
                _ => return Err(failure("historical effect absence arm is unknown")),
            }
        }
        _ => return Err(failure("historical replay evidence arm is unknown")),
    }
    Ok(())
}

pub(super) fn verify_recursive_historical_locator_order(
    historical_kind: &str,
    historical_element: &Value,
    current_locator: &Value,
) -> Result<(), WireError> {
    if historical_kind == "ReconcileIncompleteRecoveryArtifact" {
        let nested = field(historical_element, "targetIdentity")?;
        if receipt_sequence(phase_locator(nested)?)? >= receipt_sequence(current_locator)? {
            return Err(failure("recursive historical locator does not decrease"));
        }
    }
    Ok(())
}

pub(super) fn verify_historical_noop_completion_proof(
    payload: &Value,
    journals: &StoreJournals,
) -> Result<(), WireError> {
    if field(payload, "historicalCompletionResultTag")?.as_str() != Some("NoOp") {
        return Ok(());
    }
    let completion = frame_for_receipt(journals, field(payload, "historicalCompletionReceipt")?)
        .ok_or_else(|| failure("historical NoOp completion receipt is absent"))?;
    if completion.schema != V3Schema::RepairCompletion
        || completion
            .value
            .pointer("/result/tag")
            .and_then(Value::as_str)
            != Some("NoOp")
        || completion.value.pointer("/result/proofReason") != payload.get("proofReason")
        || field(payload, "proofReason")?.is_null()
        || !field(payload, "replayEvidence")?.is_null()
    {
        return Err(failure(
            "historical NoOp must reuse its exact approved proof only",
        ));
    }
    Ok(())
}

pub(super) fn verify_historical_reconciliation(
    operation: &Value,
    expectation: &Value,
    current_plan: &RecoveryPlan,
    current_repair_id: &str,
    journals: &StoreJournals,
    directories: &FixedDirectoryCapabilities,
) -> Result<(), WireError> {
    let payload_bytes = canonical_bytes(field(expectation, "payloadBytes")?)?;
    let payload =
        parse_v3_artifact_for_parity(&payload_bytes, V3Schema::HistoricalRecoveryReconciled)?;
    let target = field(operation, "targetIdentity")?;
    for (payload_field, target_field) in [
        ("historicalPlanId", "historicalPlanId"),
        (
            "historicalRecoveryPlanReceipt",
            "historicalRecoveryPlanReceipt",
        ),
        ("historicalRepairId", "historicalRepairId"),
        ("historicalKind", "historicalKind"),
        ("historicalPhase", "historicalPhase"),
        ("historicalIntentReceipt", "historicalIntentReceipt"),
        ("historicalEffect", "historicalEffect"),
        ("historicalCompletionReceipt", "historicalCompletionReceipt"),
        (
            "historicalCompletionResultTag",
            "historicalCompletionResultTag",
        ),
        ("historicalInventoryReceipts", "historicalInventoryReceipts"),
        ("historicalAuditHead", "historicalAuditHead"),
        ("proofReason", "proofReason"),
    ] {
        if field(&payload, payload_field)? != field(target, target_field)? {
            return Err(failure("historical reconciliation target projection drift"));
        }
    }
    for name in ["planId", "campaignId", "pvcUid", "volumeHandle"] {
        if field(&payload, name)? != field(&current_plan.value, name)? {
            return Err(failure(
                "historical reconciliation current plan scope drift",
            ));
        }
    }
    for name in [
        "volumeGeneration",
        "volumeEnrollmentHeadDigest",
        "newReceiverEnrollmentDigest",
        "newProcessActivationDigest",
    ] {
        if field(&payload, name)? != field(&current_plan.value, name)? {
            return Err(failure(
                "historical reconciliation current authority cut drift",
            ));
        }
    }
    if text(&payload, "repairId")? != current_repair_id {
        return Err(failure("historical reconciliation repair ID drift"));
    }
    if text(&payload, "currentAuthorityHeadDigest")?
        != text(
            field(&current_plan.value, "preRecoveryAuthorityHead")?,
            "headDigest",
        )?
        || field(&payload, "historicalAuditHead")?
            != field(&current_plan.value, "preRecoveryAuditHead")?
        || field(&payload, "reconciliationDisposition")?
            != field(operation, "intendedLegalDisposition")?
    {
        return Err(failure("historical reconciliation head/disposition drift"));
    }
    let historical_plan_receipt = field(&payload, "historicalRecoveryPlanReceipt")?;
    let historical_plan_frame = frame_for_receipt(journals, historical_plan_receipt)
        .ok_or_else(|| failure("historical recovery plan receipt is absent"))?;
    if historical_plan_frame.schema != V3Schema::RecoveryPlan {
        return Err(failure("historical plan locator is not a recovery plan"));
    }
    let historical_element = field(&historical_plan_frame.value, "orderedIntents")?
        .as_array()
        .and_then(|elements| {
            elements.iter().find(|element| {
                element.get("repairId").and_then(Value::as_str)
                    == payload.get("historicalRepairId").and_then(Value::as_str)
            })
        })
        .ok_or_else(|| failure("historical repair is absent from its indexed plan"))?;
    let historical_disposition = field(historical_element, "intendedLegalDisposition")?;
    let disposition_digest = domain_digest_u64(
        "cortexkit-chaos-historical-intended-disposition/v1",
        historical_disposition,
    )?;
    if field(&payload, "historicalIntendedDisposition")? != historical_disposition
        || text(&payload, "historicalIntendedDispositionSha256")? != disposition_digest
        || field(&payload, "historicalArtifactReceipt")? != phase_locator(target)?
    {
        return Err(failure(
            "historical disposition/locator reconstruction drift",
        ));
    }
    if let Some(effect) = field(&payload, "historicalEffect")?.as_object()
        && effect
            .get("resultingDispositionSha256")
            .and_then(Value::as_str)
            != Some(&disposition_digest)
    {
        return Err(failure("historical effect disposition digest drift"));
    }
    let historical_intent = field(&payload, "historicalIntentReceipt")?
        .as_object()
        .and_then(|_| {
            frame_for_receipt(journals, field(&payload, "historicalIntentReceipt").ok()?)
        });
    if let Some(intent) = historical_intent
        && (intent.schema != V3Schema::RepairIntent
            || intent.value.get("planId") != payload.get("historicalPlanId")
            || intent.value.get("repairId") != payload.get("historicalRepairId"))
    {
        return Err(failure("historical intent locator drift"));
    }
    verify_historical_noop_completion_proof(&payload, journals)?;
    if field(&payload, "historicalCompletionResultTag")?.as_str() != Some("NoOp")
        && !field(&payload, "replayEvidence")?.is_null()
    {
        verify_historical_replay_evidence(
            &payload,
            historical_intent,
            &current_plan.value,
            journals,
            directories,
        )?;
    } else if !field(&payload, "proofReason")?.is_null()
        && field(&payload, "proofReason")? != field(target, "proofReason")?
    {
        return Err(failure("historical approved proof reason drift"));
    }
    verify_recursive_historical_locator_order(
        text(&payload, "historicalKind")?,
        historical_element,
        field(&payload, "historicalArtifactReceipt")?,
    )?;
    Ok(())
}

pub(super) fn verify_only_recovery_effect(
    operation: &Value,
    journals: &StoreJournals,
    directories: &FixedDirectoryCapabilities,
    lifecycle: &ReplayedLifecycle,
    roots: &VerifiedAuthorityAnchors,
) -> Result<(), WireError> {
    let target = field(operation, "targetIdentity")?;
    match text(operation, "kind")? {
        "RetainUnreferencedT0" => {
            let entry = field(target, "bundleEntry")?;
            let (role, name, file_role) = entry_parts(entry)?;
            let observed = observed_entry(directory_for_role(directories, role)?, name, file_role)?;
            let content = field(field(entry, "fileIdentity")?, "contentIdentity")?;
            let bundle_bytes = field(target, "bundleBytes")?;
            if observed != *entry
                || text(content, "contentSha256")? != text(bundle_bytes, "sha256")?
                || text(content, "byteLength")? != text(bundle_bytes, "byteLength")?
            {
                return Err(failure("unreferenced T0 verify-only identity drift"));
            }
        }
        "ReconcileIngressBody" => {
            let entry = field(field(target, "contentDestination")?, "entry")?;
            let (role, name, file_role) = entry_parts(entry)?;
            if observed_entry(directory_for_role(directories, role)?, name, file_role)? != *entry
                || entry.pointer("/fileIdentity/contentIdentity")
                    != Some(field(target, "expectedBodyIdentity")?)
            {
                return Err(failure("ingress body verify-only identity drift"));
            }
            verify_reference_receipts(field(target, "auditReferenceReceipts")?, journals)?;
            verify_reference_receipts(field(target, "episodeReferenceReceipts")?, journals)?;
        }
        "ReconcileIngressAuditReference" => {
            let entry = field(target, "bodyEntry")?;
            let (role, name, file_role) = entry_parts(entry)?;
            if observed_entry(directory_for_role(directories, role)?, name, file_role)? != *entry
                || entry.pointer("/fileIdentity/contentIdentity")
                    != Some(field(target, "bodyIdentity")?)
                || text(target, "missingDirection")? != "None"
                || !field(target, "reconstructedReferenceAppend")?.is_null()
            {
                return Err(failure("ingress reference verify-only identity drift"));
            }
            verify_reference_receipts(field(target, "auditReferenceReceipts")?, journals)?;
            verify_reference_receipts(field(target, "episodeReferenceReceipts")?, journals)?;
        }
        "ReconcileRejectedNonceBurn" => verify_nonce_evidence(
            target,
            journals,
            NonceEvidenceProjection {
                schema: V3Schema::CommandRejected,
                request_target_field: "authenticatedRequestBytes",
                request_payload_field: "acceptControlCommandRequestBytesBase64",
                result_target_field: "rejectionResultBytes",
                result_payload_field: "rejectionResultBytesBase64",
            },
        )?,
        "ReconcileAbandonedNonceReservation" => verify_nonce_evidence(
            target,
            journals,
            NonceEvidenceProjection {
                schema: V3Schema::CommandPreparationAbandoned,
                request_target_field: "authenticatedRequestBytes",
                request_payload_field: "acceptControlCommandRequestBytesBase64",
                result_target_field: "abandonmentResultBytes",
                result_payload_field: "abandonmentResultBytesBase64",
            },
        )?,
        "ReconcileAuthorityPrerequisite" => {
            let expected = field(target, "authorityPriorReceipt")?;
            let frame = frame_for_receipt(journals, expected)
                .ok_or_else(|| failure("authority prerequisite receipt is absent from replay"))?;
            if frame.receipt.journal_id() != AUTHORITY_JOURNAL_ID {
                return Err(failure(
                    "authority prerequisite receipt is not an authority record",
                ));
            }
            verify_journal_head_binding(
                field(target, "authorityPriorHead")?,
                AUTHORITY_JOURNAL_ID,
                Some(&frame.receipt),
            )?;
            verify_prerequisite_evidence(
                field(target, "prerequisite")?,
                expected,
                journals,
                lifecycle,
                roots,
            )?;
        }
        _ => {
            return Err(failure(
                "verify-only recovery kind is outside the exact roster",
            ));
        }
    }
    Ok(())
}

pub(super) fn verify_filesystem_completion(
    result: &Value,
    effect: &PerformedFilesystemEffect,
) -> Result<(), WireError> {
    let receipt = field(result, "resultingReceipt")?;
    if text(receipt, "tag")? != "FilesystemAppliedEffectReceipt"
        || field(receipt, "preEntries")? != &Value::Array(effect.pre_entries.clone())
        || field(receipt, "postEntries")? != &Value::Array(effect.post_entries.clone())
    {
        return Err(failure(
            "filesystem completion entries differ from live effect",
        ));
    }
    let vector = field(result, "requiredFsyncReceiptVector")?;
    let items = field(vector, "items")?
        .as_array()
        .ok_or_else(|| failure("filesystem completion fsync vector must be an array"))?;
    if items != &effect.required_fsync_receipts
        || items.len() != effect.required_fsync_plan.len()
        || canonical_decimal(text(vector, "itemCount")?, "fsync itemCount")? != items.len() as u64
        || text(vector, "vectorSha256")?
            != domain_digest(
                "cortexkit-chaos-aimock-required-fsync-vector/v1",
                field(vector, "items")?,
            )?
    {
        return Err(failure(
            "filesystem completion fsync receipts differ from native effects",
        ));
    }
    for (index, (item, requirement)) in items.iter().zip(&effect.required_fsync_plan).enumerate() {
        if text(item, "nativeOperationId")? != effect.operation_id
            || text(item, "processActivationDigest")? != effect.process_activation_digest
            || canonical_decimal(text(item, "operationSequence")?, "operationSequence")?
                != (index + 1) as u64
            || text(item, "tag")? != text(requirement, "receiptTag")?
            || text(item, "directoryRole")? != text(requirement, "directoryRole")?
            || text(item, "entryName")? != text(requirement, "entryName")?
            || field(item, "success")? != &Value::Bool(true)
        {
            return Err(failure("filesystem completion fsync receipt drift"));
        }
    }
    if field(receipt, "requiredFsyncReceiptVectorSha256")? != field(vector, "vectorSha256")? {
        return Err(failure(
            "filesystem effect does not bind its exact fsync vector",
        ));
    }
    let quarantine = effect.mutation == "QuarantineNoReplace";
    let supplied_quarantine = field(receipt, "quarantineProof")?;
    if quarantine {
        let source = effect
            .pre_entries
            .iter()
            .find(|entry| !entry["fileIdentity"].is_null())
            .ok_or_else(|| failure("quarantine effect lacks its source entry"))?;
        let destination = effect
            .post_entries
            .iter()
            .find(|entry| {
                entry
                    .pointer("/fileIdentity/fileRole")
                    .and_then(Value::as_str)
                    == Some("QuarantineArtifact")
            })
            .ok_or_else(|| failure("quarantine effect lacks its destination entry"))?;
        let sequences = items
            .iter()
            .map(|item| field(item, "operationSequence").cloned())
            .collect::<Result<Vec<_>, WireError>>()?;
        let expected = json!({
            "schemaVersion": "chaos.aimock-recovery-nested/v1",
            "tag": "QuarantineProof",
            "sourceEntry": source,
            "quarantineEntry": destination,
            "contentIdentity": field(field(source, "fileIdentity")?, "contentIdentity")?,
            "fsyncOperationSequences": sequences,
        });
        if supplied_quarantine != &expected {
            return Err(failure("filesystem quarantine proof drift"));
        }
    } else if !supplied_quarantine.is_null() {
        return Err(failure("non-quarantine effect carries quarantine proof"));
    }
    let effect_without_digest = json!({
        "schemaVersion": "chaos.aimock-recovery-nested/v1",
        "tag": "FilesystemAppliedEffectReceipt",
        "preEntries": effect.pre_entries,
        "postEntries": effect.post_entries,
        "quarantineProof": supplied_quarantine,
        "requiredFsyncReceiptVectorSha256": text(vector, "vectorSha256")?,
    });
    if text(receipt, "effectSha256")?
        != domain_digest(
            "cortexkit-chaos-aimock-filesystem-effect/v1",
            &effect_without_digest,
        )?
    {
        return Err(failure("filesystem effect digest drift"));
    }
    Ok(())
}

pub(super) fn verify_source_prefix_heads(
    value: &Value,
    journals: &StoreJournals,
) -> Result<(), WireError> {
    for (field_name, journal_id, nullable) in [
        ("authority", AUTHORITY_JOURNAL_ID, false),
        ("episodes", EPISODE_JOURNAL_ID, true),
        ("commands", COMMAND_JOURNAL_ID, true),
        ("audit", AUDIT_JOURNAL_ID, false),
    ] {
        let observed = journals.replay(journal_id)?.latest_receipt();
        let supplied = field(value, field_name)?;
        match observed {
            Some(receipt) if supplied == &receipt.to_embedded_value() => {}
            None if nullable && supplied.is_null() => {}
            _ => return Err(failure("inventory source journal prefix head drift")),
        }
    }
    Ok(())
}
