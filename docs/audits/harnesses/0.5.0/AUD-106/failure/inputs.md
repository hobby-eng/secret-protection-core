# What these checks start from

`TARGETS.md` has no section on allocation entry points and program ends, so the lists were made
from `docs/API.md`, which names every public item, and from the source.

| Input | Where | Why it is on the list |
| --- | --- | --- |
| Every type and function that `docs/API.md` describes for Linux | `src/whole_api.rs`, one function for each group | a point that the linker drops cannot be read: a program that calls everything keeps them |
| The constructors of `Secret`, `ClosedSecret`, `SecretVec`, `SecretText`, `WorkArea` and `SecretLine`, their pushes and the two readings of a `Secret` | `src/refused.rs`, `secret_*`, `closed_*`, `vec_*`, `text_*`, `work_area_*`, `line_typed`, `nfkd_write` | they hold the secrets, and the guide promises an error for the `try_*` forms and the end of the process for the others |
| The saves of a file and of a folder, and `SaveOptions` with each of its three options | `src/refused.rs`, `save_*`, `make_folders` | a save must appear whole or not at all, and never replace anything, whatever ends it |
| `Worker::start`, `call` and `end` | `src/refused.rs`, `worker_start_and_call` | the parent's side of a program that keeps its secrets in another process |
| What the guide promises for a refused allocation | `docs/API.md`: the tables of `Secret`, `ClosedSecret`, `SecretVec`, `SecretText`, `WorkArea`, `Nfkd` ("`NoMemory`", "ends the process"), "Saving files" ("whole or not at all", "written bytes may remain") | each ending is compared with it |
| What `Debug` may show | `docs/API.md`, "Errors": a line's character count, a work area's size, the value of a `StackRun` | everything else that is printed must hold nothing of a secret |

`SaveOptions` of this version has no way to replace a file or to keep an old one: it allows an open
volume, a reserved name and a staging beside the name. What replacing would risk, the loss of an
old file, is tried with a save onto a name that is taken.
