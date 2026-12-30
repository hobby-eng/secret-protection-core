#[path="tests/support/secret_pages.rs"] mod secret_pages;
use secret_pages::*;
fn main() {
    // SAFETY: the process created for this test sets its own soft limit. The mapping
    // belongs to it and stays mapped until the matching munmap.
    unsafe {
        let n = usize::try_from(libc::sysconf(libc::_SC_PAGESIZE)).unwrap();
        let mut limits = std::mem::zeroed::<libc::rlimit>();
        assert_eq!(libc::getrlimit(libc::RLIMIT_MEMLOCK,&mut limits),0);
        limits.rlim_cur=(std::env::args().nth(1).unwrap().parse::<usize>().unwrap()*n) as _;
        assert_eq!(libc::setrlimit(libc::RLIMIT_MEMLOCK,&limits),0);
        let _held=SecretPages::new(1).unwrap();
        let before=gives(1);
        let p = libc::mmap(std::ptr::null_mut(),n,libc::PROT_READ|libc::PROT_WRITE,libc::MAP_ANONYMOUS|libc::MAP_PRIVATE,-1,0);
        assert_ne!(p,libc::MAP_FAILED);
        assert_eq!(libc::mlock(p,n),0);
        let during=gives(1);
        assert_eq!(libc::munmap(p,n),0);
        let after=gives(1);
        println!("before={before} ordinary_page_locked={during} after_release={after}");
        if before && !during && after {println!("affected");}
    }
}
