use super::ProcessError;
use std::ffi::c_void;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr::null_mut;

type Handle = *mut c_void;
type Bool = i32;
type Dword = u32;

const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: i32 = 9;
const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: Dword = 0x0000_2000;
const PROCESS_SET_QUOTA: Dword = 0x0100;
const PROCESS_TERMINATE: Dword = 0x0001;

#[repr(C)]
#[derive(Default)]
struct IoCounters {
    read_operation_count: u64,
    write_operation_count: u64,
    other_operation_count: u64,
    read_transfer_count: u64,
    write_transfer_count: u64,
    other_transfer_count: u64,
}

#[repr(C)]
#[derive(Default)]
struct JobObjectBasicLimitInformation {
    per_process_user_time_limit: i64,
    per_job_user_time_limit: i64,
    limit_flags: Dword,
    minimum_working_set_size: usize,
    maximum_working_set_size: usize,
    active_process_limit: Dword,
    affinity: usize,
    priority_class: Dword,
    scheduling_class: Dword,
}

#[repr(C)]
#[derive(Default)]
struct JobObjectExtendedLimitInformation {
    basic_limit_information: JobObjectBasicLimitInformation,
    io_info: IoCounters,
    process_memory_limit: usize,
    job_memory_limit: usize,
    peak_process_memory_used: usize,
    peak_job_memory_used: usize,
}

#[link(name = "kernel32")]
extern "system" {
    fn CreateJobObjectW(lp_job_attributes: *mut c_void, lp_name: *const u16) -> Handle;
    fn SetInformationJobObject(
        h_job: Handle,
        job_object_info_class: i32,
        lp_job_object_info: *const c_void,
        cb_job_object_info_length: Dword,
    ) -> Bool;
    fn AssignProcessToJobObject(h_job: Handle, h_process: Handle) -> Bool;
    fn TerminateJobObject(h_job: Handle, u_exit_code: u32) -> Bool;
    fn OpenProcess(
        dw_desired_access: Dword,
        b_inherit_handle: Bool,
        dw_process_id: Dword,
    ) -> Handle;
    fn GetLastError() -> Dword;
}

/// RAII wrapper around a Windows Job Object configured with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
/// When this handle is closed (including when the parent UI process crashes or is killed),
/// Windows automatically terminates all assigned child processes.
pub struct JobObject {
    handle: OwnedHandle,
}

impl JobObject {
    pub fn new() -> Result<Self, ProcessError> {
        // SAFETY: null attributes and name request an anonymous job. Take sole
        // ownership of the non-null kernel handle before configuring it. The
        // repr(C) limits structure matches the class and remains live for its byte size.
        unsafe {
            let handle = CreateJobObjectW(null_mut(), null_mut());
            if handle.is_null() {
                return Err(ProcessError::JobObjectError(format!(
                    "CreateJobObjectW failed with error {}",
                    GetLastError()
                )));
            }

            let handle = OwnedHandle::from_raw_handle(handle);
            let mut info = JobObjectExtendedLimitInformation::default();
            info.basic_limit_information.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;

            let ok = SetInformationJobObject(
                handle.as_raw_handle(),
                JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
                &info as *const _ as *const c_void,
                std::mem::size_of::<JobObjectExtendedLimitInformation>() as Dword,
            );

            if ok == 0 {
                let err = GetLastError();
                return Err(ProcessError::JobObjectError(format!(
                    "SetInformationJobObject failed with error {}",
                    err
                )));
            }

            Ok(Self { handle })
        }
    }

    pub fn assign_pid(&self, pid: u32) -> Result<(), ProcessError> {
        // SAFETY: OpenProcess takes scalar arguments. A successful return is
        // an owned kernel handle. Both handles remain live through assignment.
        unsafe {
            let proc_handle = OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, 0, pid);
            if proc_handle.is_null() {
                return Err(ProcessError::JobObjectError(format!(
                    "OpenProcess({}) failed with error {}",
                    pid,
                    GetLastError()
                )));
            }

            let proc_handle = OwnedHandle::from_raw_handle(proc_handle);
            let ok =
                AssignProcessToJobObject(self.handle.as_raw_handle(), proc_handle.as_raw_handle());
            let err = GetLastError();

            if ok == 0 {
                return Err(ProcessError::JobObjectError(format!(
                    "AssignProcessToJobObject(pid={}) failed with error {}",
                    pid, err
                )));
            }
            Ok(())
        }
    }

    pub fn remove_pid(&self, _pid: u32) {
        // Win32 JobObjects automatically disassociate exited processes.
    }

    pub fn terminate(&self) {
        // SAFETY: self borrows the live job handle and termination does not close it.
        unsafe {
            let _ = TerminateJobObject(self.handle.as_raw_handle(), 1);
        }
    }
}
