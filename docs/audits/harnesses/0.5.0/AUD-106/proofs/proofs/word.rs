
#[cfg(kani)]
mod proofs {
    #![allow(unsafe_code, static_mut_refs, reason = "a model of the system's keys")]
    use super::keys::{KeyWord, system};

    // Kani cannot follow the system's own calls. So the first proof is about the number that is
    // given to them, and the second puts a model in the place of the three functions that call.

    /// Whatever number the system gives a key, kept as a word the way `make` keeps it, `known`
    /// gives the same number back.
    #[kani::proof]
    fn a_key_comes_back_from_its_word() {
        let key: libc::pthread_key_t = kani::any();
        kani::cover!(key == u32::MAX, "the largest key");
        assert!(system::known_as(key as u32 as usize) == key, "the key comes back");
    }

    /// The system in the model: the one key it gave, of any number, and this thread's word.
    static mut KEY: Option<usize> = None;
    static mut WORD: usize = 0;

    fn make() -> Option<usize> {
        let key: u32 = kani::any();
        unsafe { KEY = Some(key as usize) };
        Some(key as usize)
    }

    fn get(key: usize) -> usize {
        assert!(unsafe { KEY } == Some(key), "the system hears the key it gave");
        unsafe { WORD }
    }

    fn set(key: usize, word: usize) -> bool {
        assert!(unsafe { KEY } == Some(key), "the system hears the key it gave");
        unsafe { WORD = word };
        true
    }

    /// Under any key number of 32 bits, any word: 0 before one is set, then the last one set,
    /// whole.
    #[kani::proof]
    #[kani::stub(super::keys::system::make, make)]
    #[kani::stub(super::keys::system::get, get)]
    #[kani::stub(super::keys::system::set, set)]
    fn a_word_comes_back_under_every_key() {
        let word = KeyWord::new();
        assert!(word.get() == 0, "0 before a word is set");
        for _ in 0..2 {
            let own: usize = kani::any();
            assert!(word.set(own), "the word is kept");
            kani::cover!(own == usize::MAX, "the largest word");
            assert!(word.get() == own, "the word comes back whole");
        }
    }
}
