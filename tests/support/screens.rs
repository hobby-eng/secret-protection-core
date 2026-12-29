//! What a terminal was sent of private screens, read one after another: each is entered and
//! cleared, then cleared again and left, and only then the next. The number of exits alone would
//! not tell one screen left twice from two, nor one left without its clearing, for which that of
//! the entry could stand where nothing was written. The library's unit tests take it too.

/// Enters a private screen, and leaves it.
const ON: &str = "\x1b[?1049h";
const OFF: &str = "\x1b[?1049l";
/// The clearing, right after the entry and right before the exit.
const CLEARED: &str = "\x1b[2J\x1b[H";
/// The exit with its clearing, as a screen is left.
pub(crate) const LEAVE: &str = "\x1b[2J\x1b[H\x1b[?1049l";

/// What each private screen in `shown` holds. `shown` may begin within one, as what a later reading
/// of the terminal gives, and ends within none.
#[track_caller]
pub(crate) fn screens(shown: &str) -> Vec<&str> {
    let mut held = Vec::new();
    let mut rest = shown;
    let mut within = match (shown.find(ON), shown.find(OFF)) {
        (Some(on), Some(off)) => off < on,
        (on, off) => on.is_none() && off.is_some(),
    };
    loop {
        if within {
            let Some((screen, after)) = rest.split_once(OFF) else {
                panic!("a screen is not left: {shown:?}");
            };
            assert!(!screen.contains(ON), "a screen within one: {shown:?}");
            let Some(screen) = screen.strip_suffix(CLEARED) else {
                panic!("a screen is left as it is: {shown:?}");
            };
            held.push(screen);
            rest = after;
        } else if let Some((between, after)) = rest.split_once(ON) {
            assert!(!between.contains(OFF), "a screen is left twice: {shown:?}");
            let Some(after) = after.strip_prefix(CLEARED) else {
                panic!("a screen is entered as it was: {shown:?}");
            };
            rest = after;
        } else {
            assert!(!rest.contains(OFF), "a screen is left twice: {shown:?}");
            return held;
        }
        within = !within;
    }
}

/// What the one private screen in `shown` holds, whose exit is the last thing there.
#[track_caller]
pub(crate) fn one_screen(shown: &str) -> &str {
    let held = screens(shown);
    let [screen] = held[..] else {
        panic!("{} screens: {shown:?}", held.len());
    };
    assert!(shown.ends_with(LEAVE), "words after the screen: {shown:?}");
    screen
}

/// An exit without its clearing, one too many or too few, one in another order and words after it
/// are each found out.
#[test]
fn a_screen_not_left_once_and_cleared_is_found_out() {
    let (enter, leave) = (format!("{ON}{CLEARED}"), LEAVE);
    assert_eq!(screens("no screen"), [""; 0]);
    assert_eq!(one_screen(&format!("before{enter}a{leave}")), "a");
    assert_eq!(one_screen(&format!("a{leave}")), "a");
    let two = format!("{enter}a{leave}between{enter}b{leave}after");
    assert_eq!(screens(&two), ["a", "b"]);
    assert_eq!(screens(&format!("a{leave}{enter}b{leave}")), ["a", "b"]);
    for wrong in [
        format!("{enter}a"),
        format!("{enter}{OFF}"),
        format!("{ON}{leave}"),
        format!("{ON}a{leave}"),
        format!("{enter}a{OFF}"),
        format!("{enter}a\x1b[H{OFF}"),
        format!("{enter}a\x1b[2J{OFF}"),
        format!("{enter}a{CLEARED}b{OFF}"),
        format!("{enter}a{leave}{leave}"),
        format!("{enter}a{leave}b{leave}{enter}"),
        format!("{enter}a{enter}b{leave}{leave}"),
        format!("{enter}{enter}{enter}{enter}{leave}{leave}{leave}{leave}"),
        format!("{enter}a{leave}{enter}b"),
    ] {
        assert!(crate::panics::panic_of(|| screens(&wrong).len()).is_some());
        assert!(crate::panics::panic_of(|| one_screen(&wrong).len()).is_some());
    }
    for not_one in ["", &two, &format!("{enter}a{leave}after")] {
        assert!(crate::panics::panic_of(|| one_screen(not_one).len()).is_some());
    }
}
