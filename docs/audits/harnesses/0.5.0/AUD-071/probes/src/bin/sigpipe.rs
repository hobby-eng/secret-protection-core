//! AUD-071 probe: a Unix worker that ends while its parent is still writing a request, with
//! SIGPIPE at its default disposition in the parent (argument "default") or ignored (anything
//! else). A request longer than the worker's limit makes the worker end after the length.
fn main() {
    use secret_protection_core::{Options, Secret, Worker, serve};
    if serve(16, |request| {
        let mut secret = Secret::with_capacity(request.len().max(1));
        secret.push(request).unwrap();
        secret
    }) {
        return;
    }
    let default = std::env::args().nth(1).as_deref() == Some("default");
    if default {
        // SAFETY: sets the process's disposition of SIGPIPE back to the default, as C programs have.
        #[allow(unsafe_code, reason = "the one call that sets the disposition")]
        unsafe { libc::signal(libc::SIGPIPE, libc::SIG_DFL) };
    }
    println!("parent SIGPIPE {}", if default { "default" } else { "ignored (Rust's runtime)" });
    let mut worker = Worker::start(Options::new(), &[]).unwrap();
    let ended = worker.call(&vec![0_u8; 8 << 20], 16);
    println!("returned: {:?}", ended.map(|_| ()).map_err(|error| error.kind()));
}
