# Inputs of the machine-code and timing checks

A path is on the list when secret bytes pass through its compiled code: it compares them, wipes
them, copies them or leaves them on a stack. The list comes from the source, by following every
public function that takes, holds or returns secret bytes, and every `Drop` that wipes some.

`consumer/src/lib.rs` calls each path that was read from a function of its own, whose name survives
in a release build. The planted faults there begin with `control_`.

## Read in this run

Targets: `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`, `wasm32-unknown-unknown`.

| Function of the consumer | What it reaches in the library | Why it is on the list |
| --- | --- | --- |
| `secret_path_equal_bytes` | `equal_bytes`, `src/compare.rs:11`, slices of any length | The library's only promise about time: "in a time that does not depend on their contents" (`docs/API.md`, "Compare secret bytes") |
| `secret_path_equal_16`, `secret_path_equal_32` | the same with a length the compiler knows | A known length may be unrolled or vectorized into other code |
| `secret_path_equal_secret` | the same on `Secret::as_bytes`, `src/protect.rs:234` | How a program compares a secret it holds; the checks of `as_bytes` come first |
| `secret_path_drop_secret` | `Drop for Secret`, `src/protect.rs:323` | The wipe before the pages are given back |
| `secret_path_drop_text` | the drop of `SecretText`, a `Secret` inside | The same wipe; the compiler merges both into one piece of code |
| `secret_path_drop_vec` | `Drop for Typed`, `src/os/typed.rs:145`, on WebAssembly `src/protect/vec.rs:263`, with `u16` | Each value is wiped, then the whole room |
| `secret_path_drop_keys` | the same with `[u8; 32]` | Values larger than a register |
| `secret_path_cleared_stack` | `with_cleared_stack`, `src/stack.rs:233`, key captured by reference | The use the guide recommends |
| `secret_path_cleared_stack_value` | the same, key captured and returned by value | The guide: "what `work` captures and returns leaves no second copy in the frames of the call" |

Values for the clock and for Memcheck: made-up bytes only. Lengths 0 to 1000 for Memcheck, 16, 32,
64 and 1024 for the clock; the two values equal, or different in the first, the middle, the last or
every byte.

## Not read yet

| Path | Place | Why it is on the list |
| --- | --- | --- |
| `Secret::push`, `truncate`, `as_mut_bytes`, `as_str` | `src/protect.rs:203`, `:224`, `:303`, `:239` | Bytes copied in, cut, changed in place, read as text |
| `Secret::read_from` | `src/protect/read.rs:21` | A file read into the pages, which grow with a copy |
| `SecretText::push`, `push_str`, `truncate`, `copy_of`, `from_secret`, `write!` | `src/protect/text.rs:64`, `:71`, `:77`, `:37`, `:45`, `:126` | A character passes through a small array; a formatted number through the standard library's buffer |
| `SecretVec::push`, `from_vec`, `truncate` | `src/protect/vec.rs:93`, `:82`, `:103` | A value moved in passes through registers and the caller's stack |
| `ClosedSecret`: `push`, `truncate`, `read`, `write`, drop | `src/protect/closed.rs:136`, `:152`, `:162`, `:172`, `:247` | Pages opened and closed around each use |
| `WorkArea::wipe` and its drop | `src/protect.rs:406`, `:439` | Room for a computation's own secrets |
| `Nfkd::of`, `write` | `src/nfkd.rs`, `:63` | A passphrase decomposed character by character |
| `SecretLine::apply`, `push`, `remove_last`, `clear` | `src/input.rs:285`, `:300`, `:312`, `:322` | A password typed and corrected |
| `Keystroke::to_bytes`, `from_bytes`, `KeystrokeBytes`' drop | `src/input.rs:196`, `:216`, `:245` | One typed character as bytes |
| `read_hidden_line`, `HiddenInput::next_char`, `read_secret_line` | `src/input.rs:370`, `src/input/hidden.rs:90`, `src/input/piped.rs:27` | A password read from a terminal or a pipe |
| `Worker::call`, `serve` | `src/worker.rs:390`, `:730` | Secrets in requests and answers between processes |
| `write_secret`, `PrivateScreen::write` | `src/protect.rs:927`, `src/screen.rs:253` | A secret shown |
| `TerminalFilter::filter` and the drops of its state | `src/terminal_filter.rs:192`, `:107`, `:143` | Output that may hold a secret, kept between two calls |
| `with_cleared_stack_once`, `clear_stack_steps` of each step, `run_on_protected_stack` | `src/stack.rs:319`, `:383`, `:82` | The other ways a stack is cleared |
| The zeroing allocator: `dealloc`, `realloc`, `alloc_zeroed` | `src/os/allocator.rs:65`, `:85`, `:74` | Every heap block wiped before it is given back |
| `displayable`, `undisplayable` | `src/display.rs:17`, `:52` | Text looked at character by character |

The other supported targets (macOS, iOS and its simulator, Windows with MSVC and GNU, Android) were
not built for this run, nor was a build with `opt-level = "z"`.
