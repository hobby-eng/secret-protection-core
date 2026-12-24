# Client of AUD-080

`retry.rs` is the client behind AUD-080-FUN001, as the audit ran it on `6ac66b637736ed52e458b6fe994b292e4fa3ec9c`. The report is [AUD-080](../../../0.5.0.md#aud-080). It uses synthetic data and the library's public functions alone, on Linux or macOS, as a user who is not root.

It saves a file whose writer makes the save's private folder read-only and then fails, so that the cleanup is refused. It calls `remove_left`, gives the folder its rights back and calls `remove_left` again. The first call has to name the folder, and the second to remove it with the file in it.

It needs the library of the commit to be checked. Make a Cargo project beside the repository that depends on it by path, copy `retry.rs` into its `src/main.rs`, and give it a path that does not exist yet:

```sh
cargo run -- /tmp/spc-retry
```

It prints what the save and the two calls answered and exits with 0 where the file is gone after the second call. At `6ac66b6` it exits with 101: the second call answers nothing, and the file is still there. It removes what it made in either case.
