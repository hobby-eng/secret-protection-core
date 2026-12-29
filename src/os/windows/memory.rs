//! The memory a new allocation can have on Windows ([`crate::available_memory`]): the physical
//! memory free, what Windows still promises the process, its free address space, and the room the
//! job the process is in leaves under its limits.
#![allow(
    unsafe_code,
    reason = "the memory status, process counters and job queries of Windows are foreign functions"
)]

use std::mem::size_of;
use std::ptr;

use windows_sys::Win32::System::JobObjects::{
    JOB_OBJECT_LIMIT_JOB_MEMORY, JOB_OBJECT_LIMIT_PROCESS_MEMORY,
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JobObjectBasicAccountingInformation, JobObjectExtendedLimitInformation,
    QueryInformationJobObject,
};
use windows_sys::Win32::System::ProcessStatus::{
    K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS, PROCESS_MEMORY_COUNTERS_EX,
};
use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
use windows_sys::Win32::System::Threading::GetCurrentProcess;

/// The physical memory free, standby list included; the memory the process can still commit, which
/// Windows refuses past what it has with its page files; the process's free address space, which
/// bounds a 32-bit process; the room under the process limit of the job the process is in, and
/// under that job's own limit. A query reads only that job: the limits of jobs above it are not
/// counted.
pub(crate) fn memory_figures() -> [Option<u64>; 5] {
    let mut status = MEMORYSTATUSEX {
        dwLength: size_of::<MEMORYSTATUSEX>() as u32,
        ..MEMORYSTATUSEX::default()
    };
    // SAFETY: the call writes the struct, whose size dwLength tells.
    let read = unsafe { GlobalMemoryStatusEx(&raw mut status) } != 0;
    let status = read.then_some(status);
    let [process, job] = job_rooms();
    [
        status.map(|status| status.ullAvailPhys),
        status.map(|status| status.ullAvailPageFile),
        status.map(|status| status.ullAvailVirtual),
        process,
        job,
    ]
}

/// The room under the job's process limit and under its job limit, `None` for a limit the job
/// does not set or where the process is in no job. A use that cannot be read takes the whole
/// limit.
fn job_rooms() -> [Option<u64>; 2] {
    let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    // SAFETY: a null job names the one the process is in; the call writes the struct it is given,
    // whose size it is told, and fails where the process is in no job.
    let in_job = unsafe {
        QueryInformationJobObject(
            ptr::null_mut(),
            JobObjectExtendedLimitInformation,
            (&raw mut limits).cast(),
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            ptr::null_mut(),
        )
    } != 0;
    if !in_job {
        return [None, None];
    }
    let flags = limits.BasicLimitInformation.LimitFlags;
    let committed = committed();
    let room =
        |limit: usize, used: Option<u64>| crate::memory::room(u64::try_from(limit).ok(), used);
    let process = (flags & JOB_OBJECT_LIMIT_PROCESS_MEMORY != 0)
        .then(|| room(limits.ProcessMemoryLimit, committed))
        .flatten();
    let job = (flags & JOB_OBJECT_LIMIT_JOB_MEMORY != 0)
        .then(|| {
            // Windows tells no use of a job now, only its peak: that serves where other processes
            // share the job, as it is never less.
            let used = if only_process() {
                committed
            } else {
                u64::try_from(limits.PeakJobMemoryUsed).ok()
            };
            room(limits.JobMemoryLimit, used)
        })
        .flatten();
    [process, job]
}

/// The memory committed to the process, as a job's limits count it.
fn committed() -> Option<u64> {
    let mut counters = PROCESS_MEMORY_COUNTERS_EX {
        cb: size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32,
        ..PROCESS_MEMORY_COUNTERS_EX::default()
    };
    // SAFETY: the call writes as much of the struct as `cb` and its last argument tell, its
    // extended form, which starts as the plain one.
    let read = unsafe {
        K32GetProcessMemoryInfo(
            GetCurrentProcess(),
            (&raw mut counters).cast::<PROCESS_MEMORY_COUNTERS>(),
            size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32,
        )
    } != 0;
    read.then(|| u64::try_from(counters.PrivateUsage).ok())
        .flatten()
}

/// Whether the process is the only one in its job now.
fn only_process() -> bool {
    let mut accounting = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
    // SAFETY: as in `job_rooms`: the struct is the one the class names, its size told.
    let read = unsafe {
        QueryInformationJobObject(
            ptr::null_mut(),
            JobObjectBasicAccountingInformation,
            (&raw mut accounting).cast(),
            size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() as u32,
            ptr::null_mut(),
        )
    } != 0;
    read && accounting.ActiveProcesses == 1
}
