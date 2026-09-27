use super::linux::{ERROR_RULES, error};
use super::*;

#[test]
fn six_operation_error_rows_have_fixed_messages_and_closed_operation_sets() {
    let expected = [
        ("AuthorityUnavailable", "authority unavailable", false),
        ("FreshnessExpired", "freshness expired", false),
        ("AdmissionMismatch", "admission mismatch", false),
        ("PriorStateConflict", "prior state conflict", false),
        ("NonceConflict", "nonce conflict", true),
        ("Corruption", "corruption detected", true),
    ];
    assert_eq!(ERROR_RULES.len(), expected.len());
    for (rule, (code, message, needs_conflict)) in ERROR_RULES.iter().zip(expected) {
        assert_eq!(
            (rule.code, rule.message, rule.needs_conflict),
            (code, message, needs_conflict)
        );
        for operation in [
            "Inspect",
            "LookupDuplicate",
            "AcceptControlCommand",
            "ProviderIngress",
            "BeginDelivery",
            "CompleteDelivery",
            "CloseClient",
        ] {
            let request = serde_json::json!({"operation":operation, "requestId":"1", "authoritySessionId":"0".repeat(64)});
            let conflict = needs_conflict.then_some("a".repeat(64));
            let outcome = error(&request, code, conflict.as_deref());
            if rule.operations.contains(&operation) {
                let OperationDisposition::Respond(value) = outcome else {
                    panic!("L905 permits {code} for {operation}");
                };
                assert_eq!(
                    value["result"],
                    serde_json::json!({
                        "tag":"OperationError", "code":code, "message":message,
                        "conflictSha256":conflict, "retryable":false,
                    })
                );
            } else {
                assert!(
                    matches!(outcome, OperationDisposition::Close),
                    "L905 forbids {code} for {operation}"
                );
            }
        }
        if needs_conflict {
            let request = serde_json::json!({"operation":"AcceptControlCommand","requestId":"1","authoritySessionId":"0".repeat(64)});
            assert!(matches!(
                error(&request, code, None),
                OperationDisposition::Close
            ));
        }
    }
}

#[test]
fn unrecognized_operation_error_code_cannot_emit() {
    let request = serde_json::json!({"operation":"Inspect", "requestId":"1", "authoritySessionId":"0".repeat(64)});
    assert!(matches!(
        error(&request, "Other", None),
        OperationDisposition::Close
    ));
}

fn otherwise_valid_inspect_request(operation: &str, schema: &str) -> serde_json::Value {
    serde_json::json!({
        "schemaVersion":schema, "operation":operation, "requestId":"1",
        "authoritySessionId":"0".repeat(64), "receiverEnrollmentDigest":"1".repeat(64),
        "processActivationDigest":"2".repeat(64), "freshnessHeadDigest":"3".repeat(64),
        "admissionHeadDigest":"4".repeat(64), "volumeEnrollmentHeadDigest":"5".repeat(64),
    })
}

#[test]
fn unknown_operation_literal_is_rejected_by_exact_request_parser() {
    let request =
        otherwise_valid_inspect_request("EighthOperation", "chaos.aimock-inspect-request/v1");
    let bytes = crate::canonical_value(&request);
    assert!(parse_request(bytes.as_bytes()).is_err());
}

#[test]
fn unknown_schema_literal_is_rejected_by_exact_request_parser() {
    let request = otherwise_valid_inspect_request("Inspect", "chaos.aimock-eighth/v1");
    let bytes = crate::canonical_value(&request);
    assert!(parse_request(bytes.as_bytes()).is_err());
}

#[test]
fn recognized_inspect_literal_is_accepted_by_exact_request_parser() {
    let request = otherwise_valid_inspect_request("Inspect", "chaos.aimock-inspect-request/v1");
    let bytes = crate::canonical_value(&request);
    assert!(parse_request(bytes.as_bytes()).is_ok());
}
