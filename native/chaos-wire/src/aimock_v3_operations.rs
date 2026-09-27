//! Bun operations that inspect authority state or record unmatched ingress without creating an episode.

#[cfg(target_os = "linux")]
mod linux {
    use std::sync::Arc;

    use base64::Engine;
    use serde_json::{Value, json};
    use sha2::Digest;

    use crate::WireError;
    use crate::aimock_v3::{V3Schema, parse_v3_artifact_for_parity};
    use crate::aimock_v3_authority::{BunAuthorityError, SharedBunAuthority};

    // Inspect, LookupDuplicate, ProviderIngress, and CloseClient work before an episode exists.
    // AcceptControlCommand, BeginDelivery, and CompleteDelivery require an accepted Arm
    // and have no dispatch arm while the authority remains in the no-episode state.
    const OPERATIONS: [(&str, &str, &[&str], usize); 7] = [
        ("Inspect", "chaos.aimock-inspect-request/v1", &[], 64 * 1024),
        (
            "LookupDuplicate",
            "chaos.aimock-lookup-duplicate/v1",
            &["nonce", "authenticatedRequestSha256"],
            128 * 1024,
        ),
        (
            "AcceptControlCommand",
            "chaos.aimock-accept-control-command/v1",
            &["commandBundleBase64", "commandBundleSha256"],
            16 * 1024 * 1024,
        ),
        (
            "ProviderIngress",
            "chaos.aimock-provider-ingress/v1",
            &[
                "method",
                "rawTarget",
                "normalizedHeaders",
                "bodyBytesBase64",
                "bodyByteLength",
                "bodySha256",
            ],
            6 * 1024 * 1024,
        ),
        (
            "BeginDelivery",
            "chaos.aimock-begin-delivery/v1",
            &[
                "actionId",
                "episode",
                "attempt",
                "handlerId",
                "clientBindingId",
                "providerRequestIdentitySha256",
                "authorizedPriorReceipt",
                "replacementEligibilityReceipt",
            ],
            6 * 1024 * 1024,
        ),
        (
            "CompleteDelivery",
            "chaos.aimock-complete-delivery/v1",
            &[
                "actionId",
                "episode",
                "attempt",
                "deliveryStartedReceipt",
                "watermarkId",
                "deliveryWriteResult",
                "postStartCauseEvidence",
            ],
            256 * 1024,
        ),
        (
            "CloseClient",
            "chaos.aimock-close-client/v1",
            &["closeReason"],
            64 * 1024,
        ),
    ];
    const PREFIX: [&str; 8] = [
        "schemaVersion",
        "operation",
        "requestId",
        "authoritySessionId",
        "receiverEnrollmentDigest",
        "processActivationDigest",
        "freshnessHeadDigest",
        "admissionHeadDigest",
    ];

    pub(crate) enum OperationDisposition {
        Respond(Value),
        Close,
    }

    fn malformed() -> WireError {
        WireError("Bun operation is not in the closed request grammar".to_owned())
    }

    pub(crate) fn parse_request(bytes: &[u8]) -> Result<Value, WireError> {
        let value: Value = serde_json::from_slice(bytes).map_err(|_| malformed())?;
        let object = value.as_object().ok_or_else(malformed)?;
        let operation = value["operation"].as_str().ok_or_else(malformed)?;
        let (_, schema, fields, limit) = OPERATIONS
            .iter()
            .find(|row| row.0 == operation)
            .ok_or_else(malformed)?;
        if value["schemaVersion"] != *schema
            || bytes.len() > *limit
            || object.len() != PREFIX.len() + 1 + fields.len()
            || !PREFIX
                .iter()
                .chain(["volumeEnrollmentHeadDigest"].iter())
                .chain(fields.iter())
                .all(|key| object.contains_key(*key))
        {
            return Err(malformed());
        }
        match operation {
            "LookupDuplicate"
                if !["nonce", "authenticatedRequestSha256"].iter().all(|field| {
                    value[*field]
                        .as_str()
                        .is_some_and(|text| text.len() == 64 && hex::decode(text).is_ok())
                }) =>
            {
                return Err(malformed());
            }
            "CloseClient"
                if !matches!(
                    value["closeReason"].as_str(),
                    Some("ClientRequested" | "ProtocolShutdown")
                ) =>
            {
                return Err(malformed());
            }
            "ProviderIngress" => {
                let body = value["bodyBytesBase64"].as_str().ok_or_else(malformed)?;
                let decoded = base64::engine::general_purpose::STANDARD
                    .decode(body)
                    .map_err(|_| malformed())?;
                if base64::engine::general_purpose::STANDARD.encode(&decoded) != body
                    || value["bodyByteLength"]
                        .as_str()
                        .and_then(|x| x.parse::<usize>().ok())
                        != Some(decoded.len())
                    || value["bodySha256"] != hex::encode(sha2::Sha256::digest(&decoded))
                {
                    return Err(malformed());
                }
            }
            _ => {}
        }
        let schema = match operation {
            "Inspect" => V3Schema::InspectRequest,
            "LookupDuplicate" => V3Schema::LookupDuplicateRequest,
            "AcceptControlCommand" => V3Schema::AcceptControlCommandRequest,
            "ProviderIngress" => V3Schema::ProviderIngressRequest,
            "BeginDelivery" => V3Schema::BeginDeliveryRequest,
            "CompleteDelivery" => V3Schema::CompleteDeliveryRequest,
            "CloseClient" => V3Schema::CloseClientRequest,
            _ => unreachable!(),
        };
        parse_v3_artifact_for_parity(bytes, schema)
    }

    // The protocol fixes six error codes and the operations allowed to emit each
    // (docs/chaos-suite-design.md L905). Callers cannot supply error messages.
    pub(super) struct ErrorRule {
        pub(super) code: &'static str,
        pub(super) message: &'static str,
        pub(super) operations: &'static [&'static str],
        pub(super) needs_conflict: bool,
    }
    const ALL: &[&str] = &[
        "Inspect",
        "LookupDuplicate",
        "AcceptControlCommand",
        "ProviderIngress",
        "BeginDelivery",
        "CompleteDelivery",
        "CloseClient",
    ];
    const ACTIVE: &[&str] = &[
        "Inspect",
        "LookupDuplicate",
        "AcceptControlCommand",
        "ProviderIngress",
        "BeginDelivery",
        "CompleteDelivery",
    ];
    const CONFLICT: &[&str] = &[
        "AcceptControlCommand",
        "ProviderIngress",
        "BeginDelivery",
        "CompleteDelivery",
    ];
    pub(super) const ERROR_RULES: [ErrorRule; 6] = [
        // Suppressed: absent readiness stops setup and runner loss closes the socket;
        // neither emits AuthorityUnavailable as a response (docs/chaos-suite-design.md L905).
        ErrorRule {
            code: "AuthorityUnavailable",
            message: "authority unavailable",
            operations: ALL,
            needs_conflict: false,
        },
        // Asserted: Inspect returns FreshnessExpired when the latest window expires
        // exactly at the receiver-lock recheck (docs/chaos-suite-design.md L374, L905).
        ErrorRule {
            code: "FreshnessExpired",
            message: "freshness expired",
            operations: ACTIVE,
            needs_conflict: false,
        },
        // Built, unasserted: the lock-held freshness/admission comparison is implemented
        // but no supported operation advances admission during a ready session to exercise it
        // (docs/chaos-suite-design.md L374, L905).
        ErrorRule {
            code: "AdmissionMismatch",
            message: "admission mismatch",
            operations: ACTIVE,
            needs_conflict: false,
        },
        // Suppressed: PriorStateConflict requires an episode transition after an accepted
        // Arm, which no operation here can create (docs/chaos-suite-design.md L264, L905).
        ErrorRule {
            code: "PriorStateConflict",
            message: "prior state conflict",
            operations: CONFLICT,
            needs_conflict: false,
        },
        // Suppressed: replaying a command nonce requires AcceptControlCommand, which
        // has no no-episode dispatch arm (docs/chaos-suite-design.md L886, L905).
        ErrorRule {
            code: "NonceConflict",
            message: "nonce conflict",
            operations: &["AcceptControlCommand"],
            needs_conflict: true,
        },
        // Suppressed: Corruption requires a conflict digest from accepted Arm or
        // recovery evidence, unavailable to these operations (docs/chaos-suite-design.md L471, L905).
        ErrorRule {
            code: "Corruption",
            message: "corruption detected",
            operations: ALL,
            needs_conflict: true,
        },
    ];

    pub(super) fn error(
        request: &Value,
        code: &str,
        conflict: Option<&str>,
    ) -> OperationDisposition {
        let Some(rule) = ERROR_RULES.iter().find(|rule| rule.code == code) else {
            return OperationDisposition::Close;
        };
        let operation = request["operation"].as_str().unwrap_or_default();
        if !rule.operations.contains(&operation) || rule.needs_conflict != conflict.is_some() {
            return OperationDisposition::Close;
        }
        OperationDisposition::Respond(response(
            request,
            json!({
                "tag": "OperationError", "code": rule.code, "message": rule.message,
                "conflictSha256": conflict, "retryable": false,
            }),
        ))
    }

    fn response(request: &Value, result: Value) -> Value {
        let operation = request["operation"].as_str().unwrap_or_default();
        let schema = match operation {
            "Inspect" => "chaos.aimock-inspect-response/v1",
            "LookupDuplicate" => "chaos.aimock-lookup-duplicate-response/v1",
            "ProviderIngress" => "chaos.aimock-provider-ingress-response/v1",
            "CloseClient" => "chaos.aimock-close-client-response/v1",
            _ => "",
        };
        json!({
            "schemaVersion": schema, "operation": operation,
            "requestId": request["requestId"],
            "authoritySessionId": request["authoritySessionId"],
            "result": result,
        })
    }

    pub(crate) fn dispatch(
        request: &Value,
        authority: &Arc<SharedBunAuthority>,
    ) -> OperationDisposition {
        let operation = request["operation"].as_str().unwrap_or_default();
        if !matches!(
            operation,
            "Inspect" | "LookupDuplicate" | "ProviderIngress" | "CloseClient"
        ) {
            // Requests outside the no-episode set have no dispatch arm here and cannot
            // create episode state.
            return OperationDisposition::Close;
        }
        // CloseClient only acknowledges the authenticated connection; it does not
        // recheck current authority or modify Store (docs/chaos-suite-design.md L890).
        if operation == "CloseClient" {
            return OperationDisposition::Respond(response(
                request,
                json!({"tag":"CloseClientAcknowledged", "closed":true}),
            ));
        }
        let result = authority.with_current_operation(|snapshot, capability| match operation {
            "Inspect" => Ok(response(
                request,
                json!({
                    "tag": "InspectSuccess", "state": "NoEpisode", "episode": null,
                    "attemptCount": "0", "authorityReadinessReceipt": snapshot.readiness_receipt(),
                    "latestEpisodeReceipt": null, "releaseAuthorizedReceipt": null,
                    "replacementEligibilityReceipt": null, "handlerId": null,
                    "clientBindingId": null,
                }),
            )),
            "LookupDuplicate" => Ok(response(
                request,
                json!({
                    "tag": "DuplicateNotFound", "nonce": request["nonce"],
                }),
            )),
            "ProviderIngress" => {
                let encoded = request["bodyBytesBase64"].as_str().unwrap_or_default();
                let body = base64::engine::general_purpose::STANDARD
                    .decode(encoded)
                    .map_err(|_| BunAuthorityError::AuthorityUnavailable)?;
                capability
                    .unmatched_ingress(request, &body)
                    .map(|result| response(request, result))
            }
            _ => unreachable!(),
        });
        match result {
            Ok(Ok(value)) => OperationDisposition::Respond(value),
            Ok(Err(_)) | Err(BunAuthorityError::AuthorityUnavailable) => {
                OperationDisposition::Close
            }
            Err(BunAuthorityError::FreshnessExpired) => error(request, "FreshnessExpired", None),
            Err(BunAuthorityError::AdmissionMismatch) => error(request, "AdmissionMismatch", None),
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
#[path = "aimock_v3_operations_tests.rs"]
mod tests;

#[cfg(target_os = "linux")]
pub(crate) use linux::{OperationDisposition, dispatch, parse_request};
