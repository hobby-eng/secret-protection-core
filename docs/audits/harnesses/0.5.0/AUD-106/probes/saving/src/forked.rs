//! What a child of `fork` does to the saves of its parent: a reserved file filled by the parent
//! after the fork, one not filled, a save under way in the parent, and `remove_left` in the child.
use std::io::Write;
use std::path::{Path, PathBuf};

use secret_protection_core::{SaveOptions, publish_new_file, remove_left};

fn fork() -> libc::pid_t {
    let child = unsafe { libc::fork() };
    assert!(child >= 0);
    child
}

fn wait(child: libc::pid_t) -> i32 {
    let mut status = 0;
    assert_eq!(unsafe { libc::waitpid(child, &mut status, 0) }, child);
    status
}

fn show(what: &str, path: &Path) {
    println!("{what}: {:?}", std::fs::read(path).map(|bytes| bytes.len()));
}

fn names(folder: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(folder)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

fn main() {
    let root = PathBuf::from(std::env::args_os().nth(1).expect("a folder"));
    std::fs::create_dir(&root).unwrap();

    // 1: reserved, forked, filled by the parent, then the child ends its copy by an ordinary drop.
    let path = root.join("reserved-then-forked");
    let mut reserved = SaveOptions::new().reserve_file(&path).unwrap();
    let mut pipe = [0; 2];
    assert_eq!(unsafe { libc::pipe(pipe.as_mut_ptr()) }, 0);
    let child = fork();
    if child == 0 {
        // Waits until the parent has filled the file, then returns from the function that held it.
        let mut byte = 0_u8;
        unsafe { libc::read(pipe[0], (&raw mut byte).cast(), 1) };
        drop(reserved);
        unsafe { libc::_exit(0) };
    }
    let filled = reserved.fill(|file| file.write_all(b"public words"));
    println!("1 parent's fill: {filled:?}");
    show("1 the file right after the fill", &path);
    unsafe { libc::write(pipe[1], b"x".as_ptr().cast(), 1) };
    println!("1 child ended {}", wait(child));
    show("1 the file once the child dropped its copy", &path);
    drop(reserved);
    show("1 the file at the end", &path);

    // 2: the same with the child gone first: what the parent's fill says.
    let path = root.join("dropped-by-the-child-first");
    let mut reserved = SaveOptions::new().reserve_file(&path).unwrap();
    let child = fork();
    if child == 0 {
        drop(reserved);
        unsafe { libc::_exit(0) };
    }
    wait(child);
    println!(
        "2 parent's fill once the child dropped its copy: {:?}",
        reserved.fill(|file| file.write_all(b"public words"))
    );
    drop(reserved);

    // 3: a child that ends by `std::process::exit` runs no drop.
    let path = root.join("child-exits");
    let mut reserved = SaveOptions::new().reserve_file(&path).unwrap();
    let child = fork();
    if child == 0 {
        std::process::exit(0);
    }
    wait(child);
    println!(
        "3 parent's fill once the child called exit: {:?}",
        reserved.fill(|file| file.write_all(b"public words"))
    );
    drop(reserved);
    show("3 the file", &path);

    // 4: the child of a save's writer calls remove_left.
    let path = root.join("cleaned-by-the-child");
    let saved = publish_new_file(&path, |file| {
        file.write_all(b"public words")?;
        let child = fork();
        if child == 0 {
            let left = remove_left();
            println!("4 child's remove_left: {left:?}");
            unsafe { libc::_exit(0) };
        }
        wait(child);
        Ok(())
    });
    println!("4 parent's save: {saved:?}");
    show("4 the file", &path);

    // 5: a child of a writer that goes on with the save itself, as a return does.
    let path = root.join("both-go-on");
    let mut child = 0;
    let saved = publish_new_file(&path, |file| {
        file.write_all(b"public words")?;
        child = fork();
        Ok(())
    });
    if child == 0 {
        println!("5 child's save: {saved:?}");
        unsafe { libc::_exit(0) };
    }
    println!("5 parent's save: {saved:?}, child ended {}", wait(child));
    show("5 the file", &path);

    println!("names left: {:?}", names(&root));
    println!("remove_left: {:?}", remove_left());
}
