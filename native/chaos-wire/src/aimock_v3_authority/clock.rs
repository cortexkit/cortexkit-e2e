use super::*;

impl TrustedMonotonicClock for LinuxBoottimeClock {
    fn boot_id(&self) -> Result<String, WireError> {
        #[cfg(target_os = "linux")]
        {
            let value = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
                .map_err(|source| failure(format!("boot ID read failed: {source}")))?;
            let value = value.trim_end_matches(['\r', '\n']);
            if value.is_empty() || value.len() > 256 {
                return Err(failure("boot ID is outside its fixed bound"));
            }
            Ok(value.to_owned())
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err(failure("production CLOCK_BOOTTIME is Linux-only"))
        }
    }

    fn now_boottime(&self) -> Result<u64, WireError> {
        #[cfg(target_os = "linux")]
        {
            let mut value = libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            let result = unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut value) };
            if result != 0 || value.tv_sec < 0 || value.tv_nsec < 0 {
                return Err(failure(format!(
                    "CLOCK_BOOTTIME read failed: {}",
                    std::io::Error::last_os_error()
                )));
            }
            u64::try_from(value.tv_sec).map_err(|_| failure("CLOCK_BOOTTIME seconds exceed u64"))
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err(failure("production CLOCK_BOOTTIME is Linux-only"))
        }
    }
}

impl ValidityWindow {
    pub(super) fn from_payload(payload: &Value) -> Result<Self, WireError> {
        let boot_id = text(payload, "bootId")?.to_owned();
        let not_before = canonical_decimal(text(payload, "notBefore")?, "notBefore")?;
        let expires_at = canonical_decimal(text(payload, "expiresAt")?, "expiresAt")?;
        if not_before >= expires_at {
            return Err(failure("lifecycle validity is not strictly increasing"));
        }
        Ok(Self {
            boot_id,
            not_before,
            expires_at,
        })
    }

    pub(super) fn assert_live(&self, clock: &dyn TrustedMonotonicClock) -> Result<(), WireError> {
        let boot_id = clock.boot_id()?;
        let now = clock.now_boottime()?;
        if boot_id != self.boot_id || now < self.not_before || now >= self.expires_at {
            return Err(failure("authority freshness is not currently valid"));
        }
        Ok(())
    }
}
