import { authorityProbeEdit } from "./authority-probe-sources.js";
import { readFileSync } from "node:fs";
import { mkdtemp, rm } from "node:fs/promises";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

// Guard-deletion matrix for the Bun listener campaign (the campaign spec, kept outside git at
// .cortexkit/internal-docs/designs/chaos-bun-listener-campaign-spec.md, "Acceptance > Slice 3").
// Each row breaks one guard, runs its named Rust test, and restores the source byte-for-byte.
// Rows that mutate the TypeScript listener recompile
// /usr/local/bin/chaos-aimock-listener before the named test and again after the restore, because
// the harness runs the compiled binary. Run in a Linux container as root, from the repository
// root: the harness rows spawn the listener as UID 65531 and bind ports 8080/7445.
// Exit codes: 0 every row red on exactly its named test; 1 a mutant survived or reddened other
// tests; 3 instrument failure (pattern not unique, baseline not green, restore mismatch).

const root = join(fileURLToPath(new URL(".", import.meta.url)), "../..");
const listenerDirectory = join(root, "src/chaos/aimock/production/listener");
const httpProvider = join(listenerDirectory, "http-provider.ts");
const main = join(listenerDirectory, "main.ts");
const authorityClient = join(listenerDirectory, "authority-client.ts");
const probe = join(listenerDirectory, "probe.ts");
const authority = join(root, "native/chaos-wire/src/aimock_v3_authority.rs");
const transport = join(root, "native/chaos-wire/src/aimock_v3_transport.rs");
const session = join(root, "native/chaos-wire/src/aimock_v3_bun_session.rs");
const listenerBinary = "/usr/local/bin/chaos-aimock-listener";
// The production image is x64. On an arm64 container the x64 binary runs only under emulation,
// where the readiness probe's FFI peer check was seen to fail intermittently, so the matrix builds
// for the container's own architecture.
const bunTarget = process.arch === "arm64" ? "bun-linux-arm64" : "bun-linux-x64";

interface Edit {
  readonly path: string;
  readonly pattern: string;
  readonly replacement: string;
}

interface Mutation {
  readonly label: string;
  readonly edits: readonly Edit[];
  readonly expectedFailure: string;
}

const edit = (path: string, pattern: string, replacement = ""): Edit => ({ path, pattern, replacement });

const factoryCallAtTransition =
  "                if let Some(factory) = bun_acceptor_factory.take() {\n                    let acceptor = factory().map_err(|error| {";
const eagerFactory =
  "        if let Some(factory) = bun_acceptor_factory.take() {\n            if let Ok(acceptor) = factory() {\n                let _ = spawn_bun_accept_loop(acceptor, std::sync::Arc::clone(&shared));\n            }\n        }\n";
const runnerReceive =
  "            // No mutex guard survives the blocking runner-channel receive.\n            let frame = channel.receive_frame().map_err(|error| {\n                runner_lifecycle_rejection(\n                    RunnerLifecycleAdmissionRejectionCode::TransportFailure,\n                    error.to_string(),\n                )\n            })?;\n";
const idleRead = "                .receive_request_tolerating_idle(V3CapClass::CommandBundle, |bytes| {";
const plainRead = "                .receive_request(V3CapClass::CommandBundle, |bytes| {";
const mustClose = "  const mustClose = () => gate.authorityClosed || (gate.draining && !receivedAnyByte);";
const failedExit = "    closeAllClients();\n    exitWith(decision.code, decision.line);\n  });";

const mutations: readonly Mutation[] = [
  // The sidecar binds authority.sock only after readiness and serves each connection; an idle
  // Bun session survives while a started request stays bounded (bun_authority_accept_*).
  { label: "W1 bind at driver entry",
    edits: [edit(authority, "    let result = (|| {\n        let mut expected_sequence = 1_u64;\n",
      `${eagerFactory}    let result = (|| {\n        let mut expected_sequence = 1_u64;\n`)],
    expectedFailure: "bun_authority_accept_rejected_transition_never_binds" },
  { label: "W2 invoke the factory before the transition",
    edits: [edit(authority, "    let result = (|| {\n        let mut expected_sequence = 1_u64;\n",
      `${eagerFactory}    let result = (|| {\n        let mut expected_sequence = 1_u64;\n`)],
    expectedFailure: "bun_authority_accept_factory_runs_once_after_readiness" },
  { label: "W2 defer the factory to the first runner event",
    edits: [
      edit(authority, factoryCallAtTransition,
        "                if let Some(factory) = None::<F> {\n                    let acceptor = factory().map_err(|error| {"),
      edit(authority, runnerReceive, `${runnerReceive}${eagerFactory}`),
    ],
    expectedFailure: "bun_authority_accept_factory_runs_once_after_readiness" },
  { label: "W2 invoke the factory under the held adapter guard",
    edits: [
      edit(authority, "                    *adapter = Some(ready.into_lifecycle_adapter());\n                    true\n",
        `                    *adapter = Some(ready.into_lifecycle_adapter());\n${eagerFactory}                    true\n`),
    ],
    expectedFailure: "bun_authority_accept_factory_runs_once_after_readiness" },
  { label: "W3 drop the hand-off to serve_connection",
    edits: [edit(authority, "        let _ = crate::aimock_v3_bun_session::serve_connection(connection, shared);\n",
      "        drop(connection);\n")],
    expectedFailure: "bun_authority_accept_serves_inspect_through_the_bound_socket" },
  { label: "W4 run the accept loop on the driver thread",
    edits: [edit(authority,
      "    std::thread::Builder::new()\n        .name(\"bun-authority-accept\".to_owned())\n        .spawn(move || run_bun_accept_loop(&acceptor, &shared))\n        .map(|_| ())\n",
      "    run_bun_accept_loop(&acceptor, &shared);\n    Ok(())\n")],
    expectedFailure: "bun_authority_accept_driver_still_reads_the_runner_channel" },
  { label: "W5 deadline on the first-byte wait",
    edits: [edit(session, idleRead, plainRead)],
    expectedFailure: "bun_authority_accept_idle_session_survives_eight_seconds" },
  { label: "W6 no deadline on the rest of a started frame",
    edits: [edit(transport,
      "                wait_for_fd(self.stream.as_raw_fd(), libc::POLLIN, &self.read_deadline)?;\n                match recvmsg_once(self.stream.as_raw_fd(), &mut destination[filled..])? {",
      "                wait_for_readable_without_deadline(self.stream.as_raw_fd())?;\n                match recvmsg_once(self.stream.as_raw_fd(), &mut destination[filled..])? {")],
    expectedFailure: "bun_authority_accept_stalled_frame_closes_within_the_progress_deadline" },

  // Listener start-up order, the readiness probe, argv, TLS material and exit codes
  // (bun_listener_process_*, driving the compiled listener).
  { label: "L1 bind 8080 before Established",
    edits: [edit(main, "  phase = \"AwaitingAuthority\";\n",
      "  Bun.listen({ hostname: BIND_HOSTNAME, port: PROVIDER_PORT, socket: { data() {} } });\n  phase = \"AwaitingAuthority\";\n")],
    expectedFailure: "bun_listener_process_not_ready_until_serving" },
  { label: "L1 answer ready in any phase",
    edits: [edit(probe, "  return phase === \"Serving\" ? \"ready Serving\\n\" : `not-ready ${phase}\\n`;",
      "  return \"ready Serving\\n\";")],
    expectedFailure: "bun_listener_process_not_ready_until_serving" },
  { label: "L2 retry cap in AwaitingAuthority",
    edits: [edit(authorityClient, "  for (;;) {\n    try {\n      return await connect();",
      "  for (let attempt = 0; ; attempt += 1) {\n    if (attempt >= 40) throw lost(\"authority retry cap reached\");\n    try {\n      return await connect();")],
    expectedFailure: "bun_listener_process_waits_for_a_delayed_sidecar" },
  { label: "L3 revert the Bun-session read to receive_request",
    edits: [edit(session, idleRead, plainRead)],
    expectedFailure: "bun_listener_process_idle_serving_keeps_its_session" },
  { label: "L4 ignore extra argv",
    edits: [edit(main, "  if (args.length === 1 && args[0] === \"readiness\") return \"probe\";",
      "  if (args[0] === \"readiness\") return \"probe\";")],
    expectedFailure: "bun_listener_process_rejects_unknown_arguments" },
  { label: "L5 skip the TLS read",
    edits: [edit(main, "  if (!tlsMaterialIsValid(TLS_DIRECTORY)) exitWith(EXIT_CODES.internal, STDERR_LINES.tls);\n")],
    expectedFailure: "bun_listener_process_tls_missing_file_exits_70" },
  { label: "L5 skip the key/certificate match",
    edits: [edit(main, "    return Buffer.compare(certificateKey, privateKeyPublicHalf) === 0;", "    return true;")],
    expectedFailure: "bun_listener_process_tls_mismatched_key_exits_70" },
  { label: "L5 check expiry",
    edits: [edit(main, "    new X509Certificate(readFileSync(join(directory, \"ca.crt\")));\n",
      "    new X509Certificate(readFileSync(join(directory, \"ca.crt\")));\n    if (Date.parse(certificate.validTo) < Date.now()) return false;\n")],
    expectedFailure: "bun_listener_process_tls_expired_material_serves" },
  { label: "L6 read TLS before the probe bind",
    edits: [edit(main,
      "  try {\n    bindProbeServer(() => phase);\n  } catch {\n    exitWith(EXIT_CODES.internal, STDERR_LINES.probeName);\n  }\n  if (!tlsMaterialIsValid(TLS_DIRECTORY)) exitWith(EXIT_CODES.internal, STDERR_LINES.tls);\n",
      "  if (!tlsMaterialIsValid(TLS_DIRECTORY)) exitWith(EXIT_CODES.internal, STDERR_LINES.tls);\n  try {\n    bindProbeServer(() => phase);\n  } catch {\n    exitWith(EXIT_CODES.internal, STDERR_LINES.probeName);\n  }\n")],
    expectedFailure: "bun_listener_process_probe_name_is_bound_before_tls_is_read" },
  { label: "L6 continue without a probe socket",
    edits: [edit(main, "  } catch {\n    exitWith(EXIT_CODES.internal, STDERR_LINES.probeName);\n  }\n", "  } catch {\n    // ignored\n  }\n")],
    expectedFailure: "bun_listener_process_probe_name_is_bound_before_tls_is_read" },
  { label: "L7 reuse the TLS line for a port bind failure",
    edits: [edit(main, "    exitWith(EXIT_CODES.internal, STDERR_LINES.portBind);", "    exitWith(EXIT_CODES.internal, STDERR_LINES.tls);")],
    expectedFailure: "bun_listener_process_control_port_taken_exits_70" },
  { label: "L7 exit 0 on a port bind failure",
    edits: [edit(main, "    exitWith(EXIT_CODES.internal, STDERR_LINES.portBind);", "    exitWith(EXIT_CODES.clean, \"\");")],
    expectedFailure: "bun_listener_process_provider_port_taken_exits_70" },
  { label: "L7 stay up with one port bound",
    edits: [edit(main, "    for (const listener of listeners) listener.stop(true);\n    exitWith(EXIT_CODES.internal, STDERR_LINES.portBind);",
      "    return;")],
    expectedFailure: "bun_listener_process_control_port_taken_exits_70" },
  { label: "L8 drop the server-side SO_PEERCRED check",
    edits: [edit(probe, "  if (socket.fd === undefined || peerUid(socket.fd) !== LISTENER_UID) {\n    socket.end();\n    return false;\n  }\n")],
    expectedFailure: "bun_listener_process_probe_refuses_a_root_client" },
  { label: "L8 close the probe connection straight after writing",
    edits: [edit(probe, "  socket.write(statusLine(currentPhase()));\n  return true;",
      "  socket.write(statusLine(currentPhase()));\n  socket.end();\n  return true;")],
    expectedFailure: "bun_listener_process_probe_answers_every_attempt" },
  { label: "L8 drop the client-side UID check",
    edits: [edit(probe, "          if (fd === undefined || peerUid(fd) !== LISTENER_UID) {", "          if (false) {")],
    expectedFailure: "bun_listener_process_probe_client_refuses_a_root_server" },
  { label: "L9 reconnect in-process",
    edits: [edit(main, failedExit,
      "    void awaitAuthority(() => connectUnixChannel(AUTHORITY_SOCKET_PATH), (ms) => new Promise((resolve) => setTimeout(resolve, ms)));\n  });")],
    expectedFailure: "bun_listener_process_authority_loss_exits_69" },

  // Shutdown on SIGTERM: in-flight port-8080 requests, listen-socket closure, exit timing.
  { label: "T1 exit on SIGTERM without waiting",
    edits: [edit(main, "      case \"Serving\":\n        phase = \"Draining\";",
      "      case \"Serving\":\n        exitWith(EXIT_CODES.clean, \"\");\n        phase = \"Draining\";")],
    expectedFailure: "bun_listener_process_sigterm_in_serving_waits_for_the_authority_close" },
  { label: "T1 keep the listen sockets open",
    edits: [edit(main, "        for (const listener of listeners) listener.stop(false);\n        gate.startDraining();",
      "        gate.startDraining();")],
    expectedFailure: "bun_listener_process_sigterm_in_serving_waits_for_the_authority_close" },
  { label: "T2 close partial connections at once on SIGTERM",
    edits: [edit(main, mustClose, "  const mustClose = () => gate.authorityClosed || gate.draining;")],
    expectedFailure: "bun_listener_process_sigterm_completes_an_arriving_request" },
  { label: "T2 exit 0 before the authority close",
    edits: [edit(main, "        gate.startDraining();\n        break;",
      "        gate.startDraining();\n        setTimeout(() => exitWith(EXIT_CODES.clean, \"\"), 1500);\n        break;")],
    expectedFailure: "bun_listener_process_sigterm_completes_an_arriving_request" },
  { label: "T3 restart the request deadline at SIGTERM",
    edits: [
      edit(main, "        if (result === GATE_CHANGED) {\n          if (mustClose()) return \"eof\";\n          continue;\n        }",
        "        if (result === GATE_CHANGED) {\n          if (mustClose()) return \"eof\";\n          return new Uint8Array(0);\n        }"),
      edit(httpProvider, "    if (chunk.length === 0) continue;\n    lastByteAt = clock.now();",
        "    lastByteAt = clock.now();\n    if (chunk.length === 0) continue;"),
    ],
    expectedFailure: "bun_listener_process_sigterm_does_not_restart_the_request_deadline" },
  { label: "T4 keep reading past the request deadline in Draining",
    edits: [edit(main, "  const clock: Clock = { now: () => performance.now() };",
      "  const clock: Clock = { now: () => (gate.draining ? 0 : performance.now()) };")],
    expectedFailure: "bun_listener_process_draining_keeps_the_request_deadline" },
  { label: "T5 keep the request deadline after the authority close",
    edits: [
      edit(main, mustClose, "  const mustClose = () => gate.draining && !receivedAnyByte;"),
      edit(main, failedExit,
        "    const exit = () => exitWith(decision.code, decision.line);\n    if (sinks.size === 0) exit();\n    else void Promise.all([...sinks].map(() => new Promise((resolve) => setTimeout(resolve, 5000)))).then(exit);\n  });"),
    ],
    expectedFailure: "bun_listener_process_authority_close_ends_partial_requests_at_once" },
  { label: "T6 treat a byteless connection as partial",
    edits: [edit(main, mustClose, "  const mustClose = () => gate.authorityClosed;")],
    expectedFailure: "bun_listener_process_sigterm_closes_byteless_connections_at_once" },
  { label: "T7 wait for the authority close in AwaitingAuthority",
    edits: [edit(main, "      case \"Starting\":\n      case \"AwaitingAuthority\":\n        exitWith(EXIT_CODES.clean, \"\");\n        break;",
      "      case \"Starting\":\n      case \"AwaitingAuthority\":\n        break;")],
    expectedFailure: "bun_listener_process_sigterm_while_awaiting_authority_exits_at_once" },
  { label: "T8 wait for the peer to close the authority socket in Authenticating",
    edits: [edit(main, "      case \"Authenticating\":\n      case \"Binding\":\n        authorityChannelClose?.();\n        exitWith(EXIT_CODES.clean, \"\");\n        break;",
      "      case \"Authenticating\":\n      case \"Binding\":\n        break;")],
    expectedFailure: "bun_listener_process_sigterm_while_authenticating_exits_at_once" },

  // Authority-session request IDs, prefix digests and the session hello.
  { label: "Q1 request ID not incremented",
    edits: [edit(authorityClient, "    this.nextRequestId += 1;\n")],
    expectedFailure: "bun_listener_process_sequential_requests_use_the_next_request_id" },
  { label: "Q1 requestId as a JSON number",
    edits: [edit(authorityClient, "    const requestId = String(this.nextRequestId);", "    const requestId = this.nextRequestId as unknown as string;")],
    expectedFailure: "bun_listener_process_sequential_requests_use_the_next_request_id" },
  { label: "Q1 empty prefix digest",
    edits: [edit(authorityClient, "    freshnessHeadDigest: session.freshnessHeadDigest,\n", "    freshnessHeadDigest: \"\",\n")],
    expectedFailure: "bun_listener_process_sequential_requests_use_the_next_request_id" },
  { label: "Q1 hello echoing a different challenge",
    edits: [edit(authorityClient, "tag: \"BunSessionHello\", challenge: challenge.challenge }));",
      "tag: \"BunSessionHello\", challenge: \"0\".repeat(64) }));")],
    expectedFailure: "bun_listener_process_sequential_requests_use_the_next_request_id" },

  // The exact bytes of the port-8080 reply and of the request the sidecar audits.
  { label: "E1 add a Date header",
    edits: [edit(httpProvider, "Connection: close\\r\\n\\r\\n`;", "Connection: close\\r\\nDate: Thu, 01 Jan 2026 00:00:00 GMT\\r\\n\\r\\n`;")],
    expectedFailure: "bun_listener_process_forwards_exact_headers_and_body" },
  { label: "E1 forward a truncated body",
    edits: [edit(httpProvider, "      body = bytes.slice(head.bodyStart, end);", "      body = bytes.slice(head.bodyStart, end - 1);")],
    expectedFailure: "bun_listener_process_forwards_exact_headers_and_body" },
  { label: "E1 emit two-member header elements",
    edits: [edit(httpProvider, "      schemaVersion: PROVIDER_HEADER_SCHEMA_VERSION,\n      tag: PROVIDER_HEADER_TAG,\n")],
    expectedFailure: "bun_listener_process_forwards_exact_headers_and_body" },
  { label: "E1 emit [name, value] header pairs",
    edits: [edit(httpProvider,
      "    normalizedHeaders: request.normalizedHeaders.map(([name, value]) => ({\n      schemaVersion: PROVIDER_HEADER_SCHEMA_VERSION,\n      tag: PROVIDER_HEADER_TAG,\n      name,\n      value,\n    })),",
      "    normalizedHeaders: request.normalizedHeaders.map(([name, value]) => [name, value]),")],
    expectedFailure: "bun_listener_process_forwards_exact_headers_and_body" },
  { label: "E1 omit framing headers",
    edits: [edit(httpProvider, "  const sorted = [...fields].sort(compareFields);",
      "  const sorted = [...fields].filter((field) => ![\"content-length\", \"transfer-encoding\", \"host\", \"expect\"].includes(field.name)).sort(compareFields);")],
    expectedFailure: "bun_listener_process_forwards_exact_headers_and_body" },
  { label: "E2 forward untrimmed values",
    edits: [edit(httpProvider, "    fields.push({ name: asciiLower(latin1(nameBytes)), value, valueBytes });",
      "    fields.push({ name: asciiLower(latin1(nameBytes)), value: latin1(rawValueBytes), valueBytes });")],
    expectedFailure: "bun_listener_process_trims_optional_whitespace" },
  { label: "E3 treat one read as a whole message",
    edits: [edit(httpProvider, "    if (step.tag === \"more\") continue;", "    if (step.tag === \"more\") return closeSilently();")],
    expectedFailure: "bun_listener_process_accumulates_a_split_head" },
  { label: "E4 forward raw chunked bytes",
    edits: [edit(httpProvider, "      body = step.body;", "      body = bytes.slice(head.bodyStart);")],
    expectedFailure: "bun_listener_process_dechunks_the_body" },
  { label: "E4 reject chunk extensions",
    edits: [edit(httpProvider, "const CHUNK_SIZE_LINE = /^([0-9A-Fa-f]+)[ \\t]*(;.*)?$/;", "const CHUNK_SIZE_LINE = /^([0-9A-Fa-f]+)$/;")],
    expectedFailure: "bun_listener_process_ignores_chunk_extensions" },
  { label: "E5 Content-Length 0 on HEAD",
    edits: [edit(httpProvider, "  const bodyBytes = encoder.encode(body);", "  const bodyBytes = encoder.encode(isHead ? \"\" : body);")],
    expectedFailure: "bun_listener_process_head_gets_the_header_block_only" },
  { label: "E5 write the body on HEAD",
    edits: [edit(httpProvider, "  return isHead ? encoder.encode(head) : concatenate([encoder.encode(head), bodyBytes]);",
      "  return concatenate([encoder.encode(head), bodyBytes]);")],
    expectedFailure: "bun_listener_process_head_gets_the_header_block_only" },
  { label: "E6 send 100 Continue",
    edits: [edit(main, "        receive: (bytes) => source.push(bytes),",
      "        receive: (bytes) => {\n          if (Buffer.from(bytes).toString(\"latin1\").toLowerCase().includes(\"expect: 100-continue\")) sink.write(new TextEncoder().encode(\"HTTP/1.1 100 Continue\\r\\n\\r\\n\"));\n          source.push(bytes);\n        },")],
    expectedFailure: "bun_listener_process_never_sends_100_continue" },
  { label: "E7 parse the second pipelined request",
    edits: [edit(httpProvider, "    return answer(step.request, forward);\n  }\n}",
      "    const first = await answer(step.request, forward);\n    const all = buffer.view();\n    const rest = new RequestReader().advance(all.subarray(all.length / 2));\n    if (rest.tag === \"done\") await forward(rest.request);\n    return first;\n  }\n}")],
    expectedFailure: "bun_listener_process_ignores_pipelined_requests" },

  // Port-8080 requests refused before forwarding, with the exact rejection bytes.
  { label: "R1 malformed request line",
    edits: [edit(httpProvider, "  if (parts.length !== 3) return rejectWith(BAD_REQUEST); // malformed request line\n")],
    expectedFailure: "bun_listener_process_rejects_a_malformed_request_line" },
  { label: "R1 HTTP/1.0",
    edits: [edit(httpProvider, "  if (latin1(versionBytes) !== \"HTTP/1.1\") return rejectWith(BAD_REQUEST);\n")],
    expectedFailure: "bun_listener_process_rejects_http_1_0" },
  { label: "R1 repeated header name",
    edits: [edit(httpProvider, "    if (seenNames.has(field.name)) return rejectWith(BAD_REQUEST); // repeated header name\n")],
    expectedFailure: "bun_listener_process_rejects_a_repeated_header" },
  { label: "R2 method outside the enum",
    edits: [edit(httpProvider, "  if (!METHODS.has(method)) return rejectWith(NOT_IMPLEMENTED);\n")],
    expectedFailure: "bun_listener_process_rejects_trace" },
  { label: "R3 target over 8192 bytes",
    edits: [edit(httpProvider, "  if (targetBytes.length > MAX_TARGET_BYTES) return rejectWith(URI_TOO_LONG);\n")],
    expectedFailure: "bun_listener_process_rejects_an_over_long_target" },
  { label: "R4 target not UTF-8",
    edits: [edit(httpProvider, "  if (rawTarget === undefined) return rejectWith(BAD_REQUEST); // target not UTF-8\n")],
    expectedFailure: "bun_listener_process_rejects_a_non_utf8_target" },
  { label: "R5 header name over 128 bytes",
    edits: [edit(httpProvider, "    if (nameBytes.length > MAX_HEADER_NAME_BYTES) return rejectWith(HEADER_FIELDS_TOO_LARGE);\n")],
    expectedFailure: "bun_listener_process_rejects_an_over_long_header_name" },
  { label: "R6 header value not UTF-8",
    edits: [edit(httpProvider, "    if (value === undefined) return rejectWith(BAD_REQUEST); // value not UTF-8\n")],
    expectedFailure: "bun_listener_process_rejects_a_non_utf8_header_value" },
  { label: "R8 declared body over 4 MiB",
    edits: [edit(httpProvider, "    if (length > MAX_BODY_BYTES) return rejectWith(CONTENT_TOO_LARGE); // declared body over 4 MiB\n")],
    expectedFailure: "bun_listener_process_rejects_an_oversized_declared_body_before_reading_it" },
  { label: "R9 chunked body past 4 MiB",
    edits: [edit(httpProvider, "      if (this.total + size > MAX_BODY_BYTES) return closeWithoutReply();\n")],
    expectedFailure: "bun_listener_process_closes_an_oversized_chunked_body" },
  { label: "R10 Content-Length with Transfer-Encoding",
    edits: [edit(httpProvider, "  if (lengthFields.length > 0 && codingFields.length > 0) return rejectWith(BAD_REQUEST); // both Content-Length and Transfer-Encoding\n")],
    expectedFailure: "bun_listener_process_rejects_content_length_with_transfer_encoding" },
  { label: "R-T chunked trailer",
    edits: [edit(httpProvider, "        if (line.length > 0) return rejectWith(BAD_REQUEST);\n")],
    expectedFailure: "bun_listener_process_rejects_chunked_trailers" },
  { label: "R11 frame budget",
    edits: [edit(httpProvider, "  if (estimate > MAX_CANONICAL_FRAME_BYTES) {", "  if (false) {")],
    expectedFailure: "bun_listener_process_rejects_the_frame_budget_fixture" },
  { label: "R-D21 request deadline",
    edits: [
      edit(httpProvider, "    if (waited >= IDLE_DEADLINE_MS) return closeSilently();\n"),
      edit(httpProvider, "    if (clock.now() - lastByteAt >= IDLE_DEADLINE_MS) return closeSilently();\n"),
    ],
    expectedFailure: "bun_listener_process_closes_a_silent_partial_head" },

  // Port 7445 until the controller relay exists: every connection closes with zero bytes.
  { label: "P1 never bind 7445",
    edits: [edit(main,
      "    listeners.push(\n      Bun.listen<SocketState>({\n        hostname: BIND_HOSTNAME,\n        port: CONTROL_PORT,\n        socket: handlers((sink) => ports.control(sink)) as never,\n      }),\n    );\n")],
    expectedFailure: "bun_listener_process_control_port_closes_without_bytes" },
  { label: "P1 write a byte on 7445",
    edits: [edit(main, "      sink.close();\n      return { receive() {}", "      sink.write(new Uint8Array([0x30]));\n      sink.close();\n      return { receive() {}")],
    expectedFailure: "bun_listener_process_control_port_closes_without_bytes" },
  { label: "P1 forward 7445 bytes",
    edits: [edit(main, "      sink.close();\n      return { receive() {}, peerClosed() {}, done: Promise.resolve() };",
      "      return { receive(bytes) { void forward({ method: \"POST\", rawTarget: \"/\", normalizedHeaders: [], body: bytes }).catch(() => undefined); sink.close(); }, peerClosed() {}, done: Promise.resolve() };")],
    expectedFailure: "bun_listener_process_control_port_does_not_forward_a_frame" },
];

function occurrences(text: string, needle: string): number {
  return text.split(needle).length - 1;
}
function identical(left: Uint8Array, right: Uint8Array): boolean {
  return left.length === right.length && left.every((byte, index) => byte === right[index]);
}
function diffStat(originalPath: string, path: string): string {
  // --no-index compares the real source bytes even when Linux cannot resolve a macOS worktree's .git pointer.
  const child = Bun.spawnSync(["git", "diff", "--no-index", "--stat", "--", originalPath, path],
    { cwd: root, env: { ...process.env, GIT_DIR: "/dev/null" }, stdout: "pipe", stderr: "pipe" });
  if (child.exitCode !== 0 && child.exitCode !== 1) {
    throw new Error(`git diff --no-index --stat failed: ${child.stderr.toString()}`);
  }
  return child.stdout.toString().trim();
}
function buildListener(): void {
  const child = Bun.spawnSync(
    ["bun", "build", "--compile", `--target=${bunTarget}`, join(listenerDirectory, "main.ts"), "--outfile", listenerBinary],
    { cwd: root, env: process.env, stdout: "pipe", stderr: "pipe" },
  );
  if (!child.success) throw new Error(`listener build failed\n${child.stdout.toString()}\n${child.stderr.toString()}`);
}
function run(name: string): { readonly started: boolean; readonly success: boolean; readonly failed: string[]; readonly output: string } {
  try {
    // Under a Bun parent the test process inherits a 1,048,576 descriptor limit and Unix-socket
    // stdio. In that environment the two probe peer-UID rows passed with their guard removed,
    // while the same mutant binary run from a shell failed as expected; the cause was not
    // isolated. Running cargo with the shell's descriptor limit and its output in a regular file
    // keeps those rows falsifiable.
    const logPath = join(baselineDirectory, "cargo-test.log");
    const child = Bun.spawnSync(
      ["sh", "-c", 'log="$1"; shift; ulimit -n 20480 && exec "$@" > "$log" 2>&1', "sh", logPath,
        // --include-ignored: the real-listener rows are #[ignore] so plain `cargo test` skips
        // them, and a skipped row would read here as a surviving mutant.
        "cargo", "test", "--locked", "-j", "2", "-p", "chaos-wire", "--lib", name, "--", "--include-ignored", "--test-threads=1"],
      { cwd: root, env: process.env, stdin: "ignore", stdout: "ignore", stderr: "ignore", timeout: 600_000 },
    );
    const output = readFileSync(logPath, "utf8");
    const failed = [...output.matchAll(/^test (.+) \.\.\. FAILED$/gm)].map(
      (match) => match[1]?.split("::").at(-1) ?? "",
    );
    // "running 1 test" is printed for an ignored test too, so a row counts as started only when
    // the test reports a result: an ignored or filtered-out test proves nothing either way.
    const reported = new RegExp(`^test \\S*${name} \\.\\.\\. (ok|FAILED)$`, "m").test(output);
    return { started: /running 1 test\b/.test(output) && reported, success: child.success, failed, output };
  } catch (error) {
    return { started: false, success: false, failed: [], output: String(error) };
  }
}
function tail(output: string): string {
  return output.split("\n").filter((line) => /panicked|FAILED|test result|error/.test(line)).slice(0, 12).join("\n");
}

const filter = process.env.BUN_LISTENER_MUTATION_FILTER;
const selected = (filter === undefined ? mutations : mutations.filter((row) => row.label.includes(filter))).map((row) => ({ ...row, edits: row.edits.map((entry) => entry.path === authority ? authorityProbeEdit(root, entry.pattern, entry.replacement) : entry) }));
if (selected.length === 0) {
  console.error(`instrument error: no row matches ${filter}`);
  process.exit(3);
}
// BUN_LISTENER_MUTATION_CHECK_ONLY=1 checks every row's positive control (each pattern occurs
// exactly once) without building, mutating or running anything; it is safe on any machine.
if (process.env.BUN_LISTENER_MUTATION_CHECK_ONLY === "1") {
  let broken = 0;
  for (const row of selected) {
    for (const entry of row.edits) {
      const found = occurrences(await Bun.file(entry.path).text(), entry.pattern);
      if (found !== 1) {
        console.error(`${row.label}: pattern matches=${found} in ${entry.path}`);
        broken += 1;
      }
    }
  }
  console.log(`${selected.length} rows checked, ${broken} broken positive controls`);
  process.exit(broken === 0 ? 0 : 3);
}

let verdict = 0;
const survivors: string[] = [];
const greenBaselines = new Set<string>();
const baselineDirectory = await mkdtemp(join(root, "scripts/probes/.bun-listener-baseline-"));
try {
  buildListener();
  for (const row of selected) {
    const paths = [...new Set(row.edits.map((entry) => entry.path))];
    const originals = new Map<string, Uint8Array>();
    for (const [index, path] of paths.entries()) {
      const original = await Bun.file(path).bytes();
      originals.set(path, original);
      await Bun.write(join(baselineDirectory, `original-${index}`), original);
    }
    const baselinePath = (path: string) => join(baselineDirectory, `original-${paths.indexOf(path)}`);
    let mutated = new Map<string, string>();
    let instrumentOk = true;
    for (const path of paths) mutated.set(path, new TextDecoder().decode(originals.get(path)));
    for (const entry of row.edits) {
      const text = mutated.get(entry.path) ?? "";
      const found = occurrences(text, entry.pattern);
      console.log(`${row.label}: positive control pattern matches=${found}`);
      if (found !== 1 || entry.pattern === entry.replacement) instrumentOk = false;
      else mutated.set(entry.path, text.replace(entry.pattern, () => entry.replacement));
    }
    if (!instrumentOk) { console.error(`${row.label}: pattern not unique or zero-delta`); verdict = 3; break; }
    if (!greenBaselines.has(row.expectedFailure)) {
      const baseline = run(row.expectedFailure);
      if (!baseline.started || !baseline.success) {
        console.error(`${row.label}: baseline could not run cleanly\n${tail(baseline.output)}`);
        verdict = 3; break;
      }
      greenBaselines.add(row.expectedFailure);
    }
    const typescript = paths.some((path) => path.endsWith(".ts"));
    try {
      for (const path of paths) {
        const bytes = new TextEncoder().encode(mutated.get(path));
        await Bun.write(path, bytes);
        if (!identical(await Bun.file(path).bytes(), bytes)) throw new Error("mutation write differs");
        const changed = diffStat(baselinePath(path), path);
        if (!changed) throw new Error("mutant has empty git diff --stat");
        console.log(`${row.label}: mutated git diff --stat: ${changed}`);
      }
      if (typescript) buildListener();
      const result = run(row.expectedFailure);
      if (!result.started) {
        console.error(`${row.label}: mutated test could not start\n${tail(result.output)}`);
        verdict = 3;
      } else if (result.success || result.failed.length !== 1 || result.failed[0] !== row.expectedFailure) {
        console.error(`${row.label}: SURVIVED or unexpected failures: ${result.failed.join(", ") || "none"}\n${tail(result.output)}`);
        survivors.push(row.label);
        verdict = Math.max(verdict, 1);
      } else {
        console.log(`${row.label}: red ${row.expectedFailure}; other failures: none\n${tail(result.output)}`);
      }
    } catch (error) {
      console.error(`${row.label}: broken instrument: ${String(error)}`);
      verdict = 3;
    } finally {
      for (const path of paths) {
        try {
          const original = originals.get(path) ?? new Uint8Array();
          await Bun.write(path, original);
          const restored = identical(await Bun.file(path).bytes(), original);
          const cleanStat = diffStat(baselinePath(path), path);
          console.log(`${row.label}: source restored byte-identical=${restored}; restored git diff --stat=${cleanStat || "(empty)"}`);
          if (!restored || cleanStat) verdict = 3;
        } catch (error) {
          console.error(`${row.label}: restore failed: ${String(error)}`);
          verdict = 3;
        }
      }
      if (typescript) buildListener();
      mutated = new Map();
    }
    if (verdict === 3) break;
  }
} finally {
  await rm(baselineDirectory, { recursive: true, force: true });
}
if (survivors.length > 0) console.error(`survivors: ${survivors.join("; ")}`);
process.exitCode = verdict;
