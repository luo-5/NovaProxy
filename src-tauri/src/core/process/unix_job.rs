use super::ProcessError;
use parking_lot::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

/// Unix process-group supervisor mirroring Win32 JobObject termination semantics.
pub struct JobObject {
    pids: Mutex<Vec<u32>>,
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
        self.pids.lock().push(pid);
        Ok(())
    }

    /// Removes an already-reaped PID so `terminate()` never signals a recycled PID.
    pub fn remove_pid(&self, pid: u32) {
        self.pids.lock().retain(|&p| p != pid);
    }

    pub fn terminate(&self) {
        self.terminate_impl(false);
    }

    fn terminate_impl(&self, non_blocking: bool) {
        if self.terminated.swap(true, Ordering::SeqCst) {
            return;
        }
        let pids = self.pids.lock().clone();
        let mut alive = Vec::new();
        for pid in &pids {
            let raw = *pid as i32;
            if raw > 0 {
                unsafe {
                    // Signal both process group and direct PID gracefully first.
                    let pg_alive = libc::kill(-raw, libc::SIGTERM) == 0;
                    let pid_alive = libc::kill(raw, libc::SIGTERM) == 0;
                    if pg_alive || pid_alive {
                        alive.push(raw);
                    }
                }
            }
        }
        if !alive.is_empty() {
            if non_blocking {
                let _ = std::thread::Builder::new()
                    .name("novaproxy-job-reap".to_string())
                    .spawn(move || {
                        std::thread::sleep(std::time::Duration::from_millis(60));
                        for raw in alive {
                            unsafe {
                                let _ = libc::kill(-raw, libc::SIGKILL);
                                let _ = libc::kill(raw, libc::SIGKILL);
                            }
                        }
                    });
            } else {
                std::thread::sleep(std::time::Duration::from_millis(60));
                for raw in alive {
                    unsafe {
                        let _ = libc::kill(-raw, libc::SIGKILL);
                        let _ = libc::kill(raw, libc::SIGKILL);
                    }
                }
            }
        }
    }
}

impl Drop for JobObject {
    fn drop(&mut self) {
        self.terminate_impl(true);
    }
}
