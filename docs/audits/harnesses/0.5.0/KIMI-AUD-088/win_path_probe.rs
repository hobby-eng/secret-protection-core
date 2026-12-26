use std::os::windows::ffi::OsStrExt;
use std::path::{Component, Path};

fn main() {
    let p1 = Path::new(r"C:\deep\new\.");
    println!("file_name new\\.: {:?}", p1.file_name());
    println!("file_name new/. : {:?}", Path::new("new/.").file_name());
    println!("components of C:\\deep\\new\\. : {:?}", p1.components().as_path());
    let abs1 = std::path::absolute(p1).unwrap();
    println!("absolute short new\\.: {:?}", abs1);
    let prefix = r"C:\";
    let filler = "a".repeat(230);
    let deep = format!("{prefix}{filler}\\new\\.");
    let deep_path = Path::new(&deep);
    let abs2 = std::path::absolute(deep_path).unwrap();
    let full_wide: Vec<u16> = abs2.as_os_str().encode_wide().collect();
    println!("deep raw len={} abs len={} abs ends with dot={} abs tail={:?}",
        deep.encode_utf16().count(), full_wide.len(),
        abs2.to_string_lossy().ends_with('.'),
        abs2.to_string_lossy().chars().rev().take(8).collect::<String>());
    let verbatim_sim = format!("\\\\?\\{}", abs2.to_string_lossy().trim_start_matches("\\\\?\\"));
    println!("verbatim(\\?\\ + absolute) ends with backslash-dot={}", verbatim_sim.ends_with("\\."));
    let device_dot = Path::new(r"C:\work\nul.");
    let has_device = device_dot.components().any(|c| matches!(c, Component::Normal(n) if n.to_string_lossy().split('.').next() == Some("nul")));
    println!("nul. device component seen={has_device}");
}
