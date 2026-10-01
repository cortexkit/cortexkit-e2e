//! The per-connection authority protocol. The production listener will pass only a
//! peer-verified transport here; the connection never accepts caller-supplied digests.

#[cfg(target_os = "linux")]
mod linux {
    use std::sync::Arc;

    use serde_json::{Value, json};

    use crate::aimock_v3::{V3CapClass, V3Schema, parse_v3_artifact_for_parity};
    use crate::aimock_v3_authority::SharedBunAuthority;
    use crate::aimock_v3_operations::{self, OperationDisposition};
    use crate::aimock_v3_transport::{PreSessionBunConnection, TransportError};

    // Session setup frames authenticate a peer before the first operation request.
    const CHALLENGE: &str = "chaos.aimock-bun-session-challenge/v1";
    const HELLO: &str = "chaos.aimock-bun-session-hello/v1";
    const ESTABLISHED: &str = "chaos.aimock-bun-session-established/v1";

    pub(crate) fn serve_connection(
        mut connection: PreSessionBunConnection,
        authority: &Arc<SharedBunAuthority>,
    ) -> Result<(), TransportError> {
        let _registered = authority
            .register_bun_connection(connection.shutdown_handle()?)
            .map_err(|_| TransportError::AuthenticationState)?;
        let snapshot = authority
            .session_snapshot()
            .map_err(|_| TransportError::AuthenticationState)?;
        let mut challenge = [0_u8; 32];
        getrandom::fill(&mut challenge).map_err(|_| TransportError::AuthenticationState)?;
        connection.send_frame(
            crate::canonical_value(&json!({
                "schemaVersion": CHALLENGE,
                "tag": "BunSessionChallenge",
                "challenge": hex::encode(challenge),
            }))
            .as_bytes(),
        )?;
        let hello = connection.receive_frame()?;
        let value: Value =
            serde_json::from_slice(&hello).map_err(|_| TransportError::AuthenticationState)?;
        let Some(object) = value.as_object() else {
            return Err(TransportError::AuthenticationState);
        };
        if object.len() != 3
            || value["schemaVersion"] != HELLO
            || value["tag"] != "BunSessionHello"
            || value["challenge"] != hex::encode(challenge)
        {
            return Err(TransportError::AuthenticationState);
        }
        let mut session_id = [0_u8; 32];
        getrandom::fill(&mut session_id).map_err(|_| TransportError::AuthenticationState)?;
        let digests = snapshot.digests();
        connection.send_frame(
            crate::canonical_value(&json!({
                "schemaVersion": ESTABLISHED,
                "tag": "BunSessionEstablished",
                "authoritySessionId": hex::encode(session_id),
                "receiverEnrollmentDigest": digests[0],
                "processActivationDigest": digests[1],
                "freshnessHeadDigest": digests[2],
                "admissionHeadDigest": digests[3],
                "volumeEnrollmentHeadDigest": digests[4],
            }))
            .as_bytes(),
        )?;
        let mut authenticated = connection.establish(session_id, &snapshot)?;
        loop {
            // The frame reader enforces canonical JSON, length, ancillary data and progress.
            // The exact parser below enforces the closed operation vocabulary before dispatch.
            // An idle listener keeps its session: waiting for the next request has no deadline,
            // while a request whose first byte has arrived must finish within the 5 s limit.
            let request: Value = authenticated
                .receive_request_tolerating_idle(V3CapClass::CommandBundle, |bytes| {
                    aimock_v3_operations::parse_request(bytes)
                })?;
            let response = match aimock_v3_operations::dispatch(&request, authority) {
                OperationDisposition::Respond(value) => value,
                OperationDisposition::Close => return Ok(()),
            };
            let bytes = crate::canonical_value(&response);
            let response_schema = match request["operation"].as_str() {
                Some("Inspect") => V3Schema::InspectResponse,
                Some("LookupDuplicate") => V3Schema::LookupDuplicateResponse,
                Some("AcceptControlCommand") => V3Schema::AcceptControlCommandResponse,
                Some("ProviderIngress") => V3Schema::ProviderIngressResponse,
                Some("BeginDelivery") => V3Schema::BeginDeliveryResponse,
                Some("CompleteDelivery") => V3Schema::CompleteDeliveryResponse,
                Some("CloseClient") => V3Schema::CloseClientResponse,
                _ => return Err(TransportError::AuthenticationState),
            };
            parse_v3_artifact_for_parity(bytes.as_bytes(), response_schema)
                .map_err(|_| TransportError::ExactParserRejected)?;
            authenticated.send_response(
                V3CapClass::Result,
                bytes.as_bytes(),
                crate::aimock_v3::canonicalize_v3_bytes,
            )?;
            if request["operation"] == "CloseClient" {
                return Ok(());
            }
        }
    }
}

#[cfg(target_os = "linux")]
pub(crate) use linux::serve_connection;
