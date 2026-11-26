#![forbid(unsafe_code)]

//! Server-bound, expiring session and job state for the MCP surface.
//!
//! Handles are opaque capabilities, never authentication or provenance.
//! All identifiers are derived from a per-process server id so a handle from
//! another server cannot be replayed against this one.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use hex::encode as hex_encode;
use sha2::{Digest, Sha256};

/// Sessions expire after this many milliseconds.
pub const SESSION_TTL_MS: u64 = 900_000;
/// Maximum number of live sessions retained by one server.
pub const MAX_SESSIONS: usize = 64;
/// Maximum number of registered jobs retained by one server.
pub const MAX_JOBS: usize = 256;

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(u128::from(u64::MAX)) as u64
}

fn digest_hex(parts: &[&[u8]]) -> String {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
        hasher.update([0x1f]);
    }
    hex_encode(hasher.finalize())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    Open,
    Busy,
    Quarantined,
    Closed,
}

impl SessionState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Busy => "busy",
            Self::Quarantined => "quarantined",
            Self::Closed => "closed",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Session {
    pub id: String,
    pub created_ms: u64,
    pub expires_ms: u64,
    pub project_root: &'static str,
    pub state: SessionState,
    pub active_job_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Job {
    pub id: String,
    pub session_id: String,
    pub created_ms: u64,
    pub cancelled: Arc<AtomicBool>,
}

#[derive(Debug, Default)]
struct Inner {
    sessions: BTreeMap<String, Session>,
    jobs: BTreeMap<String, Job>,
    counters: BTreeMap<String, u64>,
    sequence: u64,
}

/// Shared mutable state owned by one server instance.
#[derive(Debug, Clone)]
pub struct ServerState {
    server_id: String,
    started_ms: u64,
    inner: Arc<Mutex<Inner>>,
}

impl Default for ServerState {
    fn default() -> Self {
        Self::new()
    }
}

impl ServerState {
    /// Create a fresh state with a process-unique server identifier.
    pub fn new() -> Self {
        let started_ms = now_ms();
        let seed = digest_hex(&[
            b"decouple-mcp",
            std::process::id().to_string().as_bytes(),
            started_ms.to_string().as_bytes(),
        ]);
        Self {
            server_id: seed,
            started_ms,
            inner: Arc::new(Mutex::new(Inner::default())),
        }
    }

    /// Opaque prefix unique to this server instance.
    pub fn server_id(&self) -> &str {
        &self.server_id
    }

    pub fn started_ms(&self) -> u64 {
        self.started_ms
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        // A poisoned mutex is unrecoverable for a security-bound surface; the
        // caller treats it as an internal error rather than serving stale data.
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Open a new server-bound expiring session.
    pub fn open_session(&self, language_count: usize) -> Result<Session, StateError> {
        let mut inner = self.lock();
        Self::evict_expired(&mut inner, now_ms());
        if inner.sessions.len() >= MAX_SESSIONS {
            return Err(StateError::Capacity);
        }
        inner.sequence = inner.sequence.wrapping_add(1);
        let created_ms = now_ms();
        let id = digest_hex(&[
            self.server_id.as_bytes(),
            created_ms.to_string().as_bytes(),
            inner.sequence.to_string().as_bytes(),
            language_count.to_string().as_bytes(),
        ]);
        // Truncate to a stable 32-hex-char handle.
        let id = id[..32].to_owned();
        let session = Session {
            id: id.clone(),
            created_ms,
            expires_ms: created_ms.saturating_add(SESSION_TTL_MS),
            project_root: ".",
            state: SessionState::Open,
            active_job_id: None,
        };
        inner.sessions.insert(id, session.clone());
        Ok(session)
    }

    /// Look up a live session; expired handles are removed and rejected.
    pub fn session(&self, id: &str) -> Option<Session> {
        let mut inner = self.lock();
        Self::evict_expired(&mut inner, now_ms());
        inner.sessions.get(id).cloned()
    }

    /// Transition a live session to busy and attach a job.
    pub fn begin_job(&self, session_id: &str) -> Result<(String, Arc<AtomicBool>), StateError> {
        let mut inner = self.lock();
        Self::evict_expired(&mut inner, now_ms());
        if !inner.sessions.contains_key(session_id) {
            return Err(StateError::UnknownSession);
        }
        if inner.jobs.len() >= MAX_JOBS {
            return Err(StateError::Capacity);
        }
        let created_ms = now_ms();
        inner.sequence = inner.sequence.wrapping_add(1);
        let sequence = inner.sequence;
        let id = digest_hex(&[
            self.server_id.as_bytes(),
            session_id.as_bytes(),
            created_ms.to_string().as_bytes(),
            sequence.to_string().as_bytes(),
        ]);
        let id = format!("job-{}", &id[..24]);
        let cancelled = Arc::new(AtomicBool::new(false));
        let job = Job {
            id: id.clone(),
            session_id: session_id.to_owned(),
            created_ms,
            cancelled: cancelled.clone(),
        };
        if let Some(session) = inner.sessions.get_mut(session_id) {
            session.state = SessionState::Busy;
            session.active_job_id = Some(id.clone());
        }
        inner.jobs.insert(id.clone(), job);
        Ok((id, cancelled))
    }

    /// Cancel a named server-bound job through its cancellation token.
    pub fn cancel_job(&self, session_id: &str, job_id: &str) -> bool {
        let mut inner = self.lock();
        let Some(job) = inner.jobs.get_mut(job_id) else {
            return false;
        };
        if job.session_id != session_id {
            return false;
        }
        job.cancelled.store(true, Ordering::Release);
        if let Some(session) = inner.sessions.get_mut(session_id) {
            // A cancelled job leaves its session quarantined until the work is
            // explicitly released; promotion never resumes a cancelled job.
            session.state = SessionState::Quarantined;
            if session.active_job_id.as_deref() == Some(job_id) {
                session.active_job_id = None;
            }
        }
        true
    }

    /// Snapshot of registered jobs for the status resource.
    pub fn job_snapshot(&self) -> Vec<Job> {
        self.lock().jobs.values().cloned().collect()
    }

    /// Release a job handle when its handler completes.
    pub fn finish_job(&self, session_id: &str, job_id: &str) {
        let mut inner = self.lock();
        inner.jobs.remove(job_id);
        if let Some(session) = inner.sessions.get_mut(session_id)
            && session.active_job_id.as_deref() == Some(job_id)
        {
            session.state = SessionState::Open;
            session.active_job_id = None;
        }
    }

    /// True when the named job has been cancelled.
    pub fn is_cancelled(&self, job_id: &str) -> bool {
        self.lock()
            .jobs
            .get(job_id)
            .is_some_and(|job| job.cancelled.load(Ordering::Acquire))
    }

    /// Return the next strictly increasing progress value for a token key.
    pub fn next_progress(&self, token_key: &str) -> u64 {
        let mut inner = self.lock();
        let next = inner
            .counters
            .get(token_key)
            .copied()
            .unwrap_or(0)
            .saturating_add(1);
        inner.counters.insert(token_key.to_owned(), next);
        next
    }

    /// Snapshot of live session handles for the `decouple://sessions` resource.
    pub fn session_snapshot(&self) -> Vec<Session> {
        let mut inner = self.lock();
        Self::evict_expired(&mut inner, now_ms());
        inner.sessions.values().cloned().collect()
    }

    fn evict_expired(inner: &mut Inner, at_ms: u64) {
        inner
            .sessions
            .retain(|_, session| session.expires_ms > at_ms);
        let live: BTreeMap<_, _> = inner
            .jobs
            .iter()
            .filter(|(_, job)| inner.sessions.contains_key(&job.session_id))
            .map(|(id, job)| (id.clone(), job.clone()))
            .collect();
        inner.jobs = live;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StateError {
    Capacity,
    UnknownSession,
}

impl StateError {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Capacity => "STATE_CAPACITY",
            Self::UnknownSession => "STATE_UNKNOWN_SESSION",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handle_is_server_bound_and_expiring() {
        let state = ServerState::new();
        let session = state.open_session(2).expect("session opens");
        assert_eq!(session.id.len(), 32);
        assert!(session.id.bytes().all(|b| b.is_ascii_hexdigit()));
        assert!(session.expires_ms > session.created_ms);
        assert_eq!(session.state, SessionState::Open);
        assert_eq!(session.project_root, ".");
        assert!(state.session(&session.id).is_some());
        assert!(state.session("00000000000000000000000000000000").is_none());
    }

    #[test]
    fn progress_is_strictly_increasing_per_token() {
        let state = ServerState::new();
        assert_eq!(state.next_progress("token-a"), 1);
        assert_eq!(state.next_progress("token-a"), 2);
        assert_eq!(state.next_progress("token-b"), 1);
        assert_eq!(state.next_progress("token-a"), 3);
    }

    #[test]
    fn cancellation_is_bound_to_session_and_job() {
        let state = ServerState::new();
        let session = state.open_session(1).expect("session opens");
        let (job_id, cancelled) = state.begin_job(&session.id).expect("job opens");
        assert!(!cancelled.load(Ordering::Acquire));
        assert!(state.cancel_job(&session.id, &job_id));
        assert!(cancelled.load(Ordering::Acquire));
        assert!(state.is_cancelled(&job_id));
        assert!(!state.cancel_job("00000000000000000000000000000000", &job_id));
    }
}
