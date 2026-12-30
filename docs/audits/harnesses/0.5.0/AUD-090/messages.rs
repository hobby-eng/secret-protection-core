//! Format public error values. No files are created and no cleanup failure is induced.
#![forbid(unsafe_code)]

use secret_protection_core::PublishError;

fn main() {
    let name = "public-reservation";
    let stopped = PublishError::Stopped;
    println!("Stopped alone = {stopped}");
    let remaining = PublishError::LeftCopy {
        staging: name.into(),
        cause: Box::new(stopped),
    };
    let message = remaining.to_string();
    println!("With cleanup failure = {message}");
    assert!(message.contains(name));
    assert!(
        !message.contains("nothing was saved"),
        "failed cleanup cannot establish that the reservation is empty"
    );
}
