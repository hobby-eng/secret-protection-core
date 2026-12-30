//! Readers of five formats, written from `docs/API.md`, `docs/TECHNICAL.md` and the documents of the
//! systems alone, apart from the library's own: slow and simple. Each module has `vectors`, answers
//! worked out by hand that the reference must give, and `compare`, which gives the library and the
//! reference the same input and panics at the first difference.

pub mod cgroup;
pub mod frames;
pub mod setting;
pub mod terminal;
pub mod uid_map;
