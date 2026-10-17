//! Lifecycle adapter, receiver-key, current-context and Bun-operation implementations.
//!
//! Their data declarations stay private in the parent authority module; these
//! trusted descendants can use those fields without exposing them to the crate.

mod receiver;
pub(super) use receiver::*;

mod current;

mod runner_events;
pub(super) use runner_events::*;

mod transitions;
pub(super) use transitions::*;

mod bun_authority;
pub(super) use bun_authority::*;
