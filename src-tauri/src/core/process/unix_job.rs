use super::ProcessError;
use parking_lot::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

/// Unix process-group supervisor mirroring Win32 JobObject termination semantics.
pub struct JobObject {
    pids: Mutex<Vec<libc::pid_t>>,
    terminated: AtomicBool,
}

impl JobObject {
    pub fn new() -> Result<Self, ProcessError> {
        Ok(Self {
            pids: Mutex::new(Vec::new()),
            terminated: AtomicBool::new(false),
        })
    }

    pub fn assign_pid(&self, pid: u32) -> Result<(), ProcessError> {
        let pid = libc::pid_t::try_from(pid)
            .ok()
            .filter(|&pid| pid > 1)
            .ok_or_else(|| ProcessError::JobObjectError("Invalid child PID".into()))?;
        self.pids.lock().push(pid);
        Ok(())
    }

    /// Removes an already-reaped PID so `terminate()` never signals a recycled PID.
    pub fn remove_pid(&self, pid: u32) {
        self.pids.lock().retain(|&p| p as u32 != pid);
    }

    pub fn terminate(&self) {
        self.terminate_impl(false);
    }

    fn terminate_impl(&self, non_blocking: bool) {
        if self.terminated.swap(true, Ordering::SeqCst) {
            return;
        }
        let pids = std::mem::take(&mut *self.pids.lock());
        let mut groups = Vec::new();
        for pid in pids {
            // SAFETY: assign_pid only accepts values >1 representable by pid_t.
            // Negation is safe and never selects kill's process-wide -1 or 0 modes.
            unsafe {
                if libc::kill(-pid, libc::SIGTERM) == 0 {
                    groups.push(pid);
                } else {
                    // A child outside its own group has no descendants to reap via
                    // this job. Avoid retaining its numeric PID for delayed signals.
                    let _ = libc::kill(pid, libc::SIGTERM);
                }
            }
        }
        if groups.is_empty() {
            return;
        }
        let finish = move || {
            std::thread::sleep(std::time::Duration::from_millis(60));
            for pid in groups {
                // SAFETY: Only validated, strictly positive group IDs (>1) are
                // recorded above. No retained pointers or direct PID are used.
                unsafe {
                    let _ = libc::kill(-pid, libc::SIGKILL);
                }
            }
        };
        if non_blocking {
            let _ = std::thread::Builder::new()
                .name("novaproxy-job-reap".to_string())
                .spawn(finish);
        } else {
            finish();
        }
    }
}

impl Drop for JobObject {
    fn drop(&mut self) {
        self.terminate_impl(true);
    }
}

#[test]
fn process_group_rejects_special_or_out_of_range_ids() {
    let job = JobObject::new().unwrap();
    for id in [0, 1, u32::MAX] {
        assert!(job.assign_pid(id).is_err());
    }
}
