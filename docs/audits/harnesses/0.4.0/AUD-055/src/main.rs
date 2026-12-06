fn main() {
    let mode = std::env::args().nth(1).unwrap_or_default();
    if mode != "roster-overflow" {
        eprintln!("choose roster-overflow");
        std::process::exit(2);
    }
    let input = u32::MAX.to_le_bytes();
    let answer = std::panic::catch_unwind(|| {
        secret_protection_core::fuzzing::roster(&input, usize::MAX)
    });
    match answer {
        Ok(Err(error)) => {
            println!("PASS: oversized roster was refused without a panic: {error}");
        }
        Ok(Ok(ids)) => {
            println!("FAIL: oversized roster was accepted: {ids:?}");
            std::process::exit(1);
        }
        Err(_) => {
            println!("FAIL: roster count arithmetic panicked on this target");
            std::process::exit(1);
        }
    }
}
