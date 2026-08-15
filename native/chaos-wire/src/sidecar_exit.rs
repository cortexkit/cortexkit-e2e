// The library imports only the prefix; the executable compiles this file separately to classify exits.
#[allow(dead_code)]
pub(crate) const EXIT_FAILURE: i32 = 1;
#[allow(dead_code)]
pub(crate) const EXIT_READINESS_BLOCKED_BY_DESIGN: i32 = 78;
pub(crate) const READINESS_BLOCKED_BY_DESIGN_PREFIX: &str = "READINESS_BLOCKED_BY_DESIGN:";

#[allow(dead_code)]
pub(crate) fn exit_code_for_error(error: &str) -> i32 {
    if error.starts_with(READINESS_BLOCKED_BY_DESIGN_PREFIX) {
        EXIT_READINESS_BLOCKED_BY_DESIGN
    } else {
        EXIT_FAILURE
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn readiness_blocked_reason_has_a_distinct_process_exit() {
        assert_ne!(EXIT_READINESS_BLOCKED_BY_DESIGN, EXIT_FAILURE);
        assert_eq!(
            exit_code_for_error("READINESS_BLOCKED_BY_DESIGN: replacement recovery unavailable"),
            EXIT_READINESS_BLOCKED_BY_DESIGN,
        );
        assert_eq!(
            exit_code_for_error("transient transport failure"),
            EXIT_FAILURE
        );
    }
}
