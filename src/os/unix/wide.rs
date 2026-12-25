//! The calls that open and list files and tell their numbers, by one name on every Unix: with 64
//! bits also on 32-bit Linux and Android, where the plain ones refuse a size or an inode number
//! that needs more, with `EOVERFLOW`, and a write past 2 GiB, with `EFBIG`. What only asks a
//! terminal's node may use the plain `fstat`.

#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub(crate) use libc::{fstat, fstatat, openat, readdir, stat};
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) use libc::{
    fstat64 as fstat, fstatat64 as fstatat, openat64 as openat, readdir64 as readdir,
    stat64 as stat,
};
