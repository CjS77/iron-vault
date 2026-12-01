// SPDX-License-Identifier: MPL-2.0
//! Decides whether the helper may try a PIN, from the TPM's dictionary-attack state
//! ([TPM approval signer: lockout reserve](../../../design/tpm-approval-signer.md#lockout-reserve)).
//!
//! The TPM keeps one failure counter for every PIN-protected object on the machine. The helper spends at most its
//! share of that counter and leaves the rest, the lockout reserve, for other users, so Iron Vault never brings the TPM
//! into lockout. For a TPM whose maximum is 32 failures:
//!
//! ```text
//! counter  0 ─────────── 15 │ 16 ─────────── 31 │ 32
//!          the helper's share │ the reserve       │ TPM lockout
//!          (min(32 / 2, 16))  │ never spent here  │
//! ```
//!
//! With the counter at or above the share, the helper answers locked out with the wait until the TPM has forgotten
//! enough failures for one more try.

use iron_vault_tpm_protocol::Response;

/// The shortest lockout interval the helper accepts, in seconds.
///
/// The TPM forgets one failure per interval, so once the share is spent a compromised service gets at most one guess
/// every 600 seconds: 144 a day.
pub const INTERVAL_FLOOR_SECONDS: u32 = 600;
/// The most failures the helper spends, however large the TPM's maximum.
pub const MAX_SHARE: u32 = 16;

/// Holds the TPM's dictionary-attack state, read fresh at every request, and decides what it allows the helper.
///
/// The reserve holds only while one helper instance runs at a time (`MaxConnections=1`): the read and the try are two
/// TPM commands, so two instances could each read a counter below the share and both spend a try.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LockoutReserve {
    /// `TPM2_PT_LOCKOUT_COUNTER`: failures the TPM still remembers.
    pub counter: u32,
    /// `TPM2_PT_MAX_AUTH_FAIL`: failures that put the TPM into lockout.
    pub max_tries: u32,
    /// `TPM2_PT_LOCKOUT_INTERVAL`: seconds after which the TPM forgets one failure.
    pub interval_seconds: u32,
    /// `true` if and only if the TPM is in lockout: `TPMA_PERMANENT.inLockout`.
    pub in_lockout: bool,
}

impl LockoutReserve {
    /// Returns the failures the helper may spend: half the maximum, rounded down, and at most [`MAX_SHARE`].
    ///
    /// The rest, at least half, is the reserve, left for every other dictionary-attack-protected object on the
    /// machine.
    pub fn share(&self) -> u32 {
        (self.max_tries / 2).min(MAX_SHARE)
    }

    /// Returns the `06` refusal, [`Response::WeakDaSettings`], when the TPM's settings would not limit guessing: an
    /// interval below [`INTERVAL_FLOOR_SECONDS`] (0 turns protection off) or a share of 0.
    pub fn settings_refusal(&self) -> Option<Response> {
        (self.interval_seconds < INTERVAL_FLOOR_SECONDS || self.share() == 0).then_some(Response::WeakDaSettings)
    }

    /// Returns the refusal to send instead of trying a PIN, or `None` when the helper may try one.
    ///
    /// The [`settings_refusal`](Self::settings_refusal) comes first. Otherwise the helper refuses with `03`,
    /// [`Response::LockedOut`], while the TPM is in lockout or the counter has reached the share. The wait is the time
    /// the TPM takes to forget enough failures for one more try: with a share of 3, a counter of 5 and a 1000-second
    /// interval, it must forget 3 failures, so the wait is 3000 seconds.
    pub fn try_refusal(&self) -> Option<Response> {
        self.settings_refusal()
            .or_else(|| (self.in_lockout || self.counter >= self.share()).then(|| self.locked_out()))
    }

    /// Returns the `03` answer, [`Response::LockedOut`], to a sign the TPM refused because it was in lockout.
    ///
    /// `self` is the reserve read before the sign, so its counter was below the share and says nothing about the
    /// lockout. `after` is the reserve read again after the sign, or `None` when it could not be read. The answer never
    /// becomes `06`, which promises that no authorized command ran. Its wait depends on `after`:
    ///
    /// ```text
    /// counter at or over the share ─▶ from that counter, which may be under, at or over the maximum
    /// counter below the share ──────▶ from a full counter: the reading doesn't explain the lockout
    /// settings too weak, or None ───▶ from a full counter, with the settings read before the sign
    /// ```
    ///
    /// A full counter is the maximum, where the TPM enters lockout. On the last line the wait can still be too short if
    /// the settings changed after the first read: the new ones may need a longer wait, or leave the counter over the
    /// old maximum. While they are too weak, the helper won't sign at all, and its next answer is `06`.
    pub fn sign_locked_out(&self, after: Option<Self>) -> Response {
        match after.filter(|after| after.settings_refusal().is_none()) {
            Some(after) if after.counter >= after.share() => after.locked_out(),
            Some(after) => after.with_full_counter().locked_out(),
            None => self.with_full_counter().locked_out(),
        }
    }

    fn with_full_counter(self) -> Self {
        Self {
            counter: self.max_tries,
            ..self
        }
    }

    /// Builds the `03` answer with the wait for one more try. Widening before the arithmetic keeps it from overflowing.
    fn locked_out(&self) -> Response {
        let to_forget = u64::from(self.counter.saturating_sub(self.share())) + 1;
        Response::LockedOut {
            wait_seconds: to_forget * u64::from(self.interval_seconds),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reserve(counter: u32, max_tries: u32, interval_seconds: u32) -> LockoutReserve {
        LockoutReserve {
            counter,
            max_tries,
            interval_seconds,
            in_lockout: false,
        }
    }

    #[test]
    fn the_share_is_half_the_maximum_rounded_down_and_at_most_sixteen() {
        let shares: Vec<u32> = [0, 1, 2, 3, 6, 7, 32, 33, 1000]
            .iter()
            .map(|max| reserve(0, *max, 600).share())
            .collect();
        assert_eq!(shares, [0, 0, 1, 1, 3, 3, 16, 16, 16]);
    }

    #[test]
    fn weak_settings_are_refused() {
        [reserve(0, 1, 600), reserve(0, 0, 7200), reserve(0, 32, 599), reserve(0, 32, 0)]
            .iter()
            .for_each(|weak| assert_eq!(weak.try_refusal(), Some(Response::WeakDaSettings), "{weak:?}"));
        assert_eq!(reserve(0, 2, 600).settings_refusal(), None);
    }

    #[test]
    fn a_try_is_allowed_only_below_the_share() {
        assert_eq!(reserve(2, 6, 600).try_refusal(), None);
        assert_eq!(reserve(3, 6, 600).try_refusal(), Some(Response::LockedOut { wait_seconds: 600 }));
        assert_eq!(reserve(5, 6, 1000).try_refusal(), Some(Response::LockedOut { wait_seconds: 3000 }));
    }

    #[test]
    fn lockout_is_refused_whatever_the_counter() {
        let locked = LockoutReserve {
            in_lockout: true,
            ..reserve(0, 32, 7200)
        };
        assert_eq!(locked.try_refusal(), Some(Response::LockedOut { wait_seconds: 7200 }));
    }

    /// The wait after the TPM refuses a sign for lockout, when the reserve read before the sign was `(5, 32, 7200)`.
    fn wait_after_sign_lockout(after: Option<LockoutReserve>) -> u64 {
        match reserve(5, 32, 7200).sign_locked_out(after) {
            Response::LockedOut { wait_seconds } => wait_seconds,
            other => panic!("{other:?}"),
        }
    }

    fn in_lockout(reserve: LockoutReserve) -> Option<LockoutReserve> {
        Some(LockoutReserve {
            in_lockout: true,
            ..reserve
        })
    }

    #[test]
    fn a_sign_lockout_with_a_full_counter_waits_for_the_whole_reserve() {
        assert_eq!(wait_after_sign_lockout(in_lockout(reserve(32, 32, 7200))), 122_400);
    }

    /// The counter rose from 5 to 31 (the TPM has already left lockout), or past the maximum.
    #[test]
    fn a_sign_lockout_waits_for_the_counter_read_after_it() {
        assert_eq!(wait_after_sign_lockout(Some(reserve(31, 32, 7200))), 115_200);
        assert_eq!(wait_after_sign_lockout(in_lockout(reserve(40, 32, 7200))), 180_000);
        assert_eq!(wait_after_sign_lockout(in_lockout(reserve(6, 6, 1000))), 4000);
    }

    #[test]
    fn a_sign_lockout_assumes_a_full_counter_when_the_reserve_cannot_be_read_again() {
        assert_eq!(wait_after_sign_lockout(None), 122_400);
    }

    #[test]
    fn a_sign_lockout_assumes_a_full_counter_when_some_share_is_free_again() {
        [0, 15]
            .iter()
            .for_each(|counter| assert_eq!(wait_after_sign_lockout(Some(reserve(*counter, 32, 7200))), 122_400, "{counter}"));
        assert_eq!(wait_after_sign_lockout(in_lockout(reserve(0, 32, 7200))), 122_400);
        assert_eq!(wait_after_sign_lockout(Some(reserve(0, 6, 1000))), 4000);
    }

    /// An interval of 0 would give a wait of 0; the answer stays locked out, with the settings read before the sign.
    #[test]
    fn a_sign_lockout_under_weakened_settings_uses_the_earlier_settings() {
        [reserve(32, 32, 0), reserve(32, 32, 599), reserve(1, 1, 7200)]
            .iter()
            .for_each(|weak| assert_eq!(wait_after_sign_lockout(in_lockout(*weak)), 122_400, "{weak:?}"));
    }

    #[test]
    fn the_largest_wait_does_not_overflow() {
        let wait_seconds = (u64::from(u32::MAX) - 15) * u64::from(u32::MAX);
        assert_eq!(
            wait_after_sign_lockout(in_lockout(reserve(u32::MAX, u32::MAX, u32::MAX))),
            wait_seconds
        );
    }
}
