# AUD-035 harnesses

These harnesses belong to AUD-035 and review commit `96e4fdb9a6ede3b6236a05aebf01f4d485c99782` with pre-existing documentation diff SHA-256 `22764f5edd5d48bac85006090b3dda018a07939c16d6ea71307567d028bca697`. They use fixed synthetic inputs only.

- [`request-tail`](request-tail/README.md) checks through the public `Worker` and `serve` APIs that a shorter request cannot expose the tail of an earlier, longer request in the reused allocation. The reviewed revision prints `OK: no previous request bytes remain after the shorter request` and exits 0. It requires the crate's documented Linux worker prerequisites; no secret or external file is needed.

See the probe's README for its exact command, safety argument and regression behavior.
