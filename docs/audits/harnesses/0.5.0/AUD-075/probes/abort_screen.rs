//! A private screen up and the stop signals taken, then an end without a panic, by the case named.
use secret_protection_core as spc;

#[inline(never)]
fn deeper(level: u64) -> u64 {
    let frame = std::hint::black_box([level; 512]);
    deeper(std::hint::black_box(level + 1)) + std::hint::black_box(frame)[7]
}

fn refused_allocation() {
    std::alloc::handle_alloc_error(std::alloc::Layout::new::<[u8; 64]>());
}

fn main() {
    let case = std::env::args().nth(1).unwrap();
    spc::StopHandling::new().install().unwrap();
    let screen = spc::PrivateScreen::enter().unwrap();
    screen.write("synthetic words\n").unwrap();
    match case.as_str() {
        "abort" => std::process::abort(),
        "allocation" => refused_allocation(),
        "main" => {
            std::hint::black_box(deeper(1));
        }
        "thread" => {
            let _ = std::thread::spawn(|| std::hint::black_box(deeper(1))).join();
        }
        "protected" => {
            let _ = spc::run_on_protected_stack(256 << 10, spc::StackProperties::default(), || {
                std::hint::black_box(deeper(1))
            });
        }
        _ => panic!("{case}"),
    }
    drop(screen);
    unreachable!("{case}");
}
