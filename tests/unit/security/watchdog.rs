//! Watchdog lifecycle oracle: try_wait -> kill -> wait, capped output,
//! zero zombies, spawn ceiling and hard/runner deadlines.

use super::limits::{
    CAPTURED_MAX, EMITTED_MAX, HARD_TIMEOUT_SECS, MAX_SPAWNS, RUNNER_TIMEOUT_SECS, cap_bytes,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcState {
    NotSpawned,
    Running,
    Exited(i32),
    Killed,
    Reaped,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WatchError {
    SpawnCeiling,
    InvalidTransition,
    DeadlineExceeded,
}

#[derive(Debug, Clone)]
pub struct Watchdog {
    pub state: ProcState,
    pub spawned: u64,
    pub reaped: u64,
    pub captured_len: u64,
    pub emitted_len: u64,
    pub truncated: bool,
    runner_deadline_secs: u64,
    hard_deadline_secs: u64,
}

impl Watchdog {
    pub fn new() -> Self {
        Self {
            state: ProcState::NotSpawned,
            spawned: 0,
            reaped: 0,
            captured_len: 0,
            emitted_len: 0,
            truncated: false,
            runner_deadline_secs: RUNNER_TIMEOUT_SECS,
            hard_deadline_secs: HARD_TIMEOUT_SECS,
        }
    }

    pub fn spawn(&mut self) -> Result<(), WatchError> {
        if self.spawned >= MAX_SPAWNS {
            return Err(WatchError::SpawnCeiling);
        }
        if self.state != ProcState::NotSpawned {
            return Err(WatchError::InvalidTransition);
        }
        self.spawned += 1;
        self.state = ProcState::Running;
        Ok(())
    }

    /// `try_wait`: returns Some(code) when the child has exited on its own.
    pub fn try_wait(&mut self, observed_code: Option<i32>) -> Option<i32> {
        if self.state == ProcState::Running {
            if let Some(code) = observed_code {
                self.state = ProcState::Exited(code);
                return Some(code);
            }
        }
        None
    }

    /// `kill`: only legal while the child is still running.
    pub fn kill(&mut self) -> Result<(), WatchError> {
        match self.state {
            ProcState::Running => {
                self.state = ProcState::Killed;
                Ok(())
            }
            _ => Err(WatchError::InvalidTransition),
        }
    }

    /// `wait`: reaps the child and increments the reaped count.
    pub fn wait(&mut self) -> Result<(), WatchError> {
        match self.state {
            ProcState::Exited(_) | ProcState::Killed => {
                self.state = ProcState::Reaped;
                self.reaped += 1;
                Ok(())
            }
            _ => Err(WatchError::InvalidTransition),
        }
    }

    pub fn push_output(&mut self, bytes: u64) {
        let captured = cap_bytes(self.captured_len.saturating_add(bytes), CAPTURED_MAX);
        self.truncated |= captured.truncated;
        self.captured_len = captured.value;
        let emitted = cap_bytes(captured.value, EMITTED_MAX);
        self.truncated |= emitted.truncated;
        self.emitted_len = emitted.value;
    }

    pub fn enforce_deadline(&self, elapsed_secs: u64) -> Result<(), WatchError> {
        if elapsed_secs > self.hard_deadline_secs {
            Err(WatchError::DeadlineExceeded)
        } else {
            Ok(())
        }
    }

    pub fn runner_expired(&self, elapsed_secs: u64) -> bool {
        elapsed_secs > self.runner_deadline_secs
    }

    pub fn zero_zombies(&self) -> bool {
        self.spawned == self.reaped
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spawned() -> Watchdog {
        let mut watchdog = Watchdog::new();
        watchdog.spawn().unwrap();
        watchdog
    }

    #[test]
    fn natural_exit_is_reaped_with_zero_zombies() {
        let mut watchdog = spawned();
        assert_eq!(watchdog.try_wait(Some(0)), Some(0));
        assert_eq!(watchdog.state, ProcState::Exited(0));
        assert_eq!(watchdog.wait(), Ok(()));
        assert_eq!(watchdog.state, ProcState::Reaped);
        assert!(watchdog.zero_zombies());
    }

    #[test]
    fn timeout_kills_then_reaps_child() {
        let mut watchdog = spawned();
        assert_eq!(watchdog.try_wait(None), None);
        assert!(watchdog.runner_expired(RUNNER_TIMEOUT_SECS + 1));
        assert_eq!(watchdog.kill(), Ok(()));
        assert_eq!(watchdog.state, ProcState::Killed);
        assert_eq!(watchdog.wait(), Ok(()));
        assert!(watchdog.zero_zombies());
    }

    #[test]
    fn kill_is_only_legal_while_running() {
        let mut watchdog = Watchdog::new();
        assert_eq!(watchdog.kill(), Err(WatchError::InvalidTransition));
        let mut watchdog = spawned();
        assert_eq!(watchdog.kill(), Ok(()));
        assert_eq!(watchdog.kill(), Err(WatchError::InvalidTransition));
        assert_eq!(watchdog.wait(), Ok(()));
        assert_eq!(watchdog.kill(), Err(WatchError::InvalidTransition));
    }

    #[test]
    fn wait_without_terminal_state_refused() {
        let mut watchdog = spawned();
        assert_eq!(watchdog.wait(), Err(WatchError::InvalidTransition));
        assert_eq!(watchdog.reaped, 0);
        assert!(!watchdog.zero_zombies());
    }

    #[test]
    fn double_spawn_refused() {
        let mut watchdog = spawned();
        assert_eq!(watchdog.spawn(), Err(WatchError::InvalidTransition));
        assert_eq!(watchdog.spawned, 1);
    }

    #[test]
    fn spawn_ceiling_enforced() {
        let mut watchdog = Watchdog {
            spawned: MAX_SPAWNS,
            ..Watchdog::new()
        };
        assert_eq!(watchdog.spawn(), Err(WatchError::SpawnCeiling));
        assert_eq!(watchdog.reaped, 0);
    }

    #[test]
    fn output_is_captured_and_emitted_capped() {
        let mut watchdog = spawned();
        watchdog.push_output(EMITTED_MAX);
        assert_eq!(watchdog.captured_len, EMITTED_MAX);
        assert_eq!(watchdog.emitted_len, EMITTED_MAX);
        assert!(!watchdog.truncated);

        watchdog.push_output(EMITTED_MAX * 2);
        assert_eq!(watchdog.captured_len, EMITTED_MAX * 3);
        assert_eq!(watchdog.emitted_len, EMITTED_MAX);
        assert!(watchdog.truncated, "emitted tail cap must mark truncated");
    }

    #[test]
    fn captured_cap_is_never_exceeded() {
        let mut watchdog = spawned();
        watchdog.push_output(CAPTURED_MAX + 4096);
        assert_eq!(watchdog.captured_len, CAPTURED_MAX);
        assert_eq!(watchdog.emitted_len, EMITTED_MAX);
        assert!(watchdog.truncated);
    }

    #[test]
    fn hard_deadline_is_fail_closed() {
        let watchdog = spawned();
        assert_eq!(watchdog.enforce_deadline(HARD_TIMEOUT_SECS), Ok(()));
        assert_eq!(
            watchdog.enforce_deadline(HARD_TIMEOUT_SECS + 1),
            Err(WatchError::DeadlineExceeded)
        );
        assert!(!watchdog.runner_expired(RUNNER_TIMEOUT_SECS));
        assert!(watchdog.runner_expired(RUNNER_TIMEOUT_SECS + 1));
    }

    #[test]
    fn reap_count_tracks_spawn_count_across_many_children() {
        for _ in 0..MAX_SPAWNS {
            let mut watchdog = spawned();
            assert_eq!(watchdog.try_wait(Some(7)), Some(7));
            watchdog.wait().unwrap();
            assert!(watchdog.zero_zombies());
            assert_eq!(watchdog.reaped, 1);
        }
    }
}
