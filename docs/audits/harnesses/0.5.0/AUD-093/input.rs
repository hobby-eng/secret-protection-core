// The runner inserts the exact conversion from the console call site.
use std::time::Duration;
fn main() {
    let mut differences = 0;
    for us in [1, 499, 500, 999, 1000, 1001, 1999, 2000, 99_999, 100_000] {
        let slice = Duration::from_micros(us);
        include_conversion!();
        println!("left {us} us, asked {milliseconds} ms");
        differences += usize::from(Duration::from_millis(milliseconds.into()) > slice);
    }
    assert_eq!(
        differences, 0,
        "input wait requests longer than the given duration"
    );
}
