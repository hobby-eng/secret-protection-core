//! The echo hidden for a command and the stop signals taken, then an end without a panic, by the
//! case named: whether the terminal shows what is typed again.
use secret_protection_core as spc;

#[inline(never)]
fn deeper(level: u64) -> u64 {
    let frame = std::hint::black_box([level; 512]);
    deeper(std::hint::black_box(level + 1)) + std::hint::black_box(frame)[7]
}

fn main() {
    let case = std::env::args().nth(1).unwrap();
    spc::StopHandling::new().install().unwrap();
    let hidden = spc::HiddenEcho::hide().unwrap();
    match case.as_str() {
        "abort" => std::process::abort(),
        "main" => {
            std::hint::black_box(deeper(1));
        }
        "protected" => {
            let _ = spc::run_on_protected_stack(256 << 10, spc::StackProperties::default(), || {
                std::hint::black_box(deeper(1))
            });
        }
        _ => panic!("{case}"),
    }
    drop(hidden);
    unreachable!("{case}");
}
