# Checks made with the fixes of AUD-093

[`examples.py`](examples.py) takes the place of [the example check of AUD-090](../AUD-090/examples.py) from here on. That one stays as it ran, with its hash in the record. It built a block that holds a `#[test]` as a library, where the compiler leaves the whole function out ([AUD-093-BLD015](../../../0.5.0.md#aud-093)).

The check compiles each Rust block of `README.md` and `docs/API.md` as a crate of its own, one with a `#[test]` in test mode, by the library built with the features the block needs. Then it puts a type mismatch into each function of the block, one at a time, and requires the compiler to refuse it (`E0308`): a function it compiles all the same was never looked into. No example is run.

Run it at the root of the repository on Linux, with Python 3 and the toolchain of `rust-toolchain.toml`:

```sh
export CARGO_TARGET_DIR="$PWD/target/examples" CARGO_NET_OFFLINE=true
python3 -IB docs/audits/harnesses/0.5.0/AUD-093-fixes/examples.py
```

It prints the blocks and the function bodies apart, and ends with 1 where a block does not compile or a function was left out. With the fixes of AUD-093 it found 31 blocks and 32 function bodies, all of them checked.
