use super::*;

impl JournalReplay {
    pub(super) fn latest_receipt(&self) -> Option<&StoreAppendReceipt> {
        self.frames.last().map(|frame| &frame.receipt)
    }
}

impl CompletedStoreReplay {
    pub(super) fn replay(&self, journal_id: &str) -> Result<&JournalReplay, WireError> {
        self.journals
            .get(journal_id)
            .ok_or_else(|| failure("completed replay omitted a fixed Store journal"))
    }
}

impl StoreJournals {
    pub(super) fn open(directory: &VerifiedStoreDirectory) -> Result<Self, WireError> {
        let (authority, authority_replay) = open_journal(directory, AUTHORITY_JOURNAL_ID)?;
        let (episodes, episode_replay) = open_journal(directory, EPISODE_JOURNAL_ID)?;
        let (commands, command_replay) = open_journal(directory, COMMAND_JOURNAL_ID)?;
        let (audit, audit_replay) = open_journal(directory, AUDIT_JOURNAL_ID)?;
        let replay = BTreeMap::from([
            (AUTHORITY_JOURNAL_ID, authority_replay),
            (EPISODE_JOURNAL_ID, episode_replay),
            (COMMAND_JOURNAL_ID, command_replay),
            (AUDIT_JOURNAL_ID, audit_replay),
        ]);
        Ok(Self {
            authority,
            episodes,
            commands,
            audit,
            replay,
        })
    }

    pub(super) fn replay(&self, journal_id: &str) -> Result<&JournalReplay, WireError> {
        self.replay
            .get(journal_id)
            .ok_or_else(|| failure("journal is outside the fixed Store roster"))
    }

    pub(super) fn journal(&self, journal_id: &str) -> Result<&NativeStoreJournal, WireError> {
        match journal_id {
            AUTHORITY_JOURNAL_ID => Ok(&self.authority),
            EPISODE_JOURNAL_ID => Ok(&self.episodes),
            COMMAND_JOURNAL_ID => Ok(&self.commands),
            AUDIT_JOURNAL_ID => Ok(&self.audit),
            _ => Err(failure("unknown Store journal id")),
        }
    }

    pub(super) fn journal_mut(
        &mut self,
        journal_id: &str,
    ) -> Result<&mut NativeStoreJournal, WireError> {
        match journal_id {
            AUTHORITY_JOURNAL_ID => Ok(&mut self.authority),
            EPISODE_JOURNAL_ID => Ok(&mut self.episodes),
            COMMAND_JOURNAL_ID => Ok(&mut self.commands),
            AUDIT_JOURNAL_ID => Ok(&mut self.audit),
            _ => Err(failure("journal is outside the fixed Store roster")),
        }
    }

    pub(super) fn assert_live(&self) -> Result<(), WireError> {
        for (journal_id, journal) in [
            (AUTHORITY_JOURNAL_ID, &self.authority),
            (EPISODE_JOURNAL_ID, &self.episodes),
            (COMMAND_JOURNAL_ID, &self.commands),
            (AUDIT_JOURNAL_ID, &self.audit),
        ] {
            journal.assert_live_at_head(self.replay(journal_id)?.latest_receipt())?;
        }
        Ok(())
    }

    pub(super) fn complete_descriptor_replay(
        &mut self,
    ) -> Result<CompletedStoreReplay, CompletedStoreReplayRejection> {
        let mut completed = BTreeMap::new();
        for journal_id in [
            AUTHORITY_JOURNAL_ID,
            EPISODE_JOURNAL_ID,
            COMMAND_JOURNAL_ID,
            AUDIT_JOURNAL_ID,
        ] {
            let snapshot = self
                .journal_mut(journal_id)
                .and_then(NativeStoreJournal::descriptor_replay_snapshot)
                .map_err(CompletedStoreReplayRejection::ReplayIncomplete)?;
            let replay = journal_replay(journal_id, snapshot)
                .map_err(CompletedStoreReplayRejection::ReplayIncomplete)?;
            if self
                .replay(journal_id)
                .map_err(CompletedStoreReplayRejection::ReplayIncomplete)?
                != &replay
            {
                return Err(CompletedStoreReplayRejection::HeadVectorMismatch(
                    journal_id,
                ));
            }
            completed.insert(journal_id, replay);
        }
        Ok(CompletedStoreReplay {
            journals: completed,
        })
    }

    pub(super) fn append(
        &mut self,
        journal_id: &'static str,
        payload: &[u8],
        schema: V3Schema,
    ) -> Result<StoreAppendReceipt, WireError> {
        let expected_prior = self.replay(journal_id)?.latest_receipt().cloned();
        self.append_expected(journal_id, payload, schema, expected_prior.as_ref())
    }

    pub(super) fn append_expected(
        &mut self,
        journal_id: &'static str,
        payload: &[u8],
        schema: V3Schema,
        expected_prior: Option<&StoreAppendReceipt>,
    ) -> Result<StoreAppendReceipt, WireError> {
        let value = parse_v3_artifact_for_parity(payload, schema)?;
        let current_prior = self.replay(journal_id)?.latest_receipt().cloned();
        if current_prior.as_ref() != expected_prior {
            return Err(failure(
                "expected append predecessor is not the current replay head",
            ));
        }
        self.assert_live()?;
        let receipt = self.journal_mut(journal_id)?.append_and_sync(payload)?;
        self.replay
            .get_mut(journal_id)
            .expect("fixed replay map is complete")
            .frames
            .push(ObservedFrame {
                payload: payload.to_vec(),
                value,
                schema,
                receipt: receipt.clone(),
            });
        Ok(receipt)
    }

    pub(super) fn append_from_expectation(
        &mut self,
        expectation: &Value,
    ) -> Result<StoreAppendReceipt, WireError> {
        let journal_id = fixed_journal_id(text(expectation, "journalId")?)?;
        if journal_id == AUTHORITY_JOURNAL_ID {
            return Err(failure("recovery effects cannot append authority records"));
        }
        let schema = V3Schema::from_version(text(expectation, "payloadSchemaVersion")?)
            .ok_or_else(|| failure("repair append schema is outside the v3 roster"))?;
        let payload = decode(
            field(expectation, "payloadBytes")?,
            "bytesBase64",
            16 * 1024 * 1024,
        )?;
        let replay = self.replay(journal_id)?;
        let destination_prior = replay.latest_receipt().cloned();
        let expected_prior_value = expectation
            .get("priorReceipt")
            .or_else(|| expectation.get("appendPriorReceipt"))
            .ok_or_else(|| failure("append expectation lacks its stage predecessor slot"))?;
        let genesis = expectation
            .get("genesisJournal")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let stage_prior = if expected_prior_value.is_null() {
            if !genesis {
                return Err(failure("null stage predecessor is not declared genesis"));
            }
            None
        } else {
            Some(
                replay
                    .frames
                    .iter()
                    .find(|frame| expected_prior_value == &frame.receipt.to_embedded_value())
                    .map(|frame| frame.receipt.clone())
                    .ok_or_else(|| failure("stage predecessor is absent from exact replay"))?,
            )
        };
        if stage_prior.as_ref() != destination_prior.as_ref() {
            if journal_id != AUDIT_JOURNAL_ID {
                return Err(failure(
                    "append expectation predecessor is not the current destination head",
                ));
            }
            let stage_sequence = stage_prior
                .as_ref()
                .map(|receipt| receipt.sequence().parse::<u64>())
                .transpose()
                .map_err(|_| failure("audit append stage sequence is invalid"))?
                .unwrap_or(0);
            let suffix = replay
                .frames
                .iter()
                .filter(|frame| {
                    frame.receipt.sequence().parse::<u64>().unwrap_or(u64::MAX) > stage_sequence
                })
                .collect::<Vec<_>>();
            if suffix.len() != 2
                || suffix[0].schema != V3Schema::RecoveryPlan
                || suffix[1].schema != V3Schema::RepairIntent
                || field(&suffix[1].value, "recoveryPlanReceipt")?
                    != &suffix[0].receipt.to_embedded_value()
                || field(&suffix[0].value, "planId")? != field(&suffix[1].value, "planId")?
            {
                return Err(failure(
                    "audit effect append lacks its exact external plan/intent prefix",
                ));
            }
            if schema == V3Schema::HistoricalRecoveryReconciled {
                let historical =
                    parse_v3_artifact_for_parity(&payload, V3Schema::HistoricalRecoveryReconciled)?;
                if field(&suffix[0].value, "planId")? != field(&historical, "planId")?
                    || field(&suffix[1].value, "repairId")? != field(&historical, "repairId")?
                {
                    return Err(failure(
                        "historical reconciliation append plan/repair prefix drift",
                    ));
                }
            }
        }
        let prior_head = field(expectation, "priorHead")?;
        verify_journal_head_binding(prior_head, journal_id, stage_prior.as_ref())?;
        self.append_expected(journal_id, &payload, schema, destination_prior.as_ref())
    }
}

pub(super) fn open_journal(
    directory: &VerifiedStoreDirectory,
    journal_id: &'static str,
) -> Result<(NativeStoreJournal, JournalReplay), WireError> {
    let (mut journal, _) = directory.open_journal(journal_id)?;
    let snapshot = journal.descriptor_replay_snapshot()?;
    let replay = journal_replay(journal_id, snapshot)?;
    Ok((journal, replay))
}

pub(super) fn journal_replay(
    journal_id: &'static str,
    snapshot: DescriptorReplaySnapshot,
) -> Result<JournalReplay, WireError> {
    if snapshot.journal_id() != journal_id {
        return Err(failure("same-descriptor replay journal identity drift"));
    }
    let mut frames = Vec::with_capacity(snapshot.frames().len());
    for entry in snapshot.frames() {
        let raw: Value = serde_json::from_slice(entry.payload())
            .map_err(|source| failure(format!("journal payload is not JSON: {source}")))?;
        let schema = V3Schema::from_version(text(&raw, "schemaVersion")?)
            .ok_or_else(|| failure("journal payload schema is outside the approved v3 roster"))?;
        let value = parse_v3_artifact_for_parity(entry.payload(), schema)?;
        if entry.receipt().journal_id() != journal_id
            || digest(entry.payload()) != entry.receipt().payload_sha256()
        {
            return Err(failure("same-descriptor replay payload/receipt drift"));
        }
        frames.push(ObservedFrame {
            payload: entry.payload().to_vec(),
            value,
            schema,
            receipt: entry.receipt().clone(),
        });
    }
    let terminal = snapshot.terminal_head();
    let (sequence, end_offset, head_digest) =
        frames.last().map_or(("0", "0", ZERO_SHA256), |frame| {
            (
                frame.receipt.sequence(),
                frame.receipt.end_offset(),
                frame.receipt.head_digest(),
            )
        });
    if text(terminal, "schemaVersion")? != "chaos.aimock-journal-head-binding/v1"
        || text(terminal, "tag")? != "JournalHeadBinding"
        || text(terminal, "journalId")? != journal_id
        || text(terminal, "sequence")? != sequence
        || text(terminal, "endOffset")? != end_offset
        || text(terminal, "headDigest")? != head_digest
    {
        return Err(failure("same-descriptor replay terminal head drift"));
    }
    Ok(JournalReplay { frames })
}

pub(super) fn fixed_journal_id(value: &str) -> Result<&'static str, WireError> {
    match value {
        AUTHORITY_JOURNAL_ID => Ok(AUTHORITY_JOURNAL_ID),
        EPISODE_JOURNAL_ID => Ok(EPISODE_JOURNAL_ID),
        COMMAND_JOURNAL_ID => Ok(COMMAND_JOURNAL_ID),
        AUDIT_JOURNAL_ID => Ok(AUDIT_JOURNAL_ID),
        _ => Err(failure("journal is outside the fixed Store roster")),
    }
}

pub(super) fn verify_journal_head_binding(
    head: &Value,
    journal_id: &str,
    receipt: Option<&StoreAppendReceipt>,
) -> Result<(), WireError> {
    if text(head, "journalId")? != journal_id {
        return Err(failure("journal head binding has the wrong fixed journal"));
    }
    match receipt {
        Some(receipt) => {
            if text(head, "sequence")? != receipt.sequence()
                || text(head, "endOffset")? != receipt.end_offset()
                || text(head, "headDigest")? != receipt.head_digest()
                || head.pointer("/fileIdentity/device").and_then(Value::as_str)
                    != Some(receipt.device())
                || head.pointer("/fileIdentity/inode").and_then(Value::as_str)
                    != Some(receipt.inode())
            {
                return Err(failure(
                    "journal head binding differs from exact replay receipt",
                ));
            }
        }
        None => {
            if text(head, "sequence")? != "0"
                || text(head, "endOffset")? != "0"
                || text(head, "headDigest")? != ZERO_SHA256
            {
                return Err(failure(
                    "empty journal head is not the canonical zero binding",
                ));
            }
        }
    }
    Ok(())
}
