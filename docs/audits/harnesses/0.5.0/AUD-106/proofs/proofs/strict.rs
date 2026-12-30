
#[cfg(kani)]
mod proofs {
    use super::{ALL, Now, bit};

    /// The strict work of a thread, any guarantees required and any one refused or none, comes
    /// back from the one word it is kept in.
    #[kani::proof]
    #[kani::unwind(5)]
    fn strict_work_comes_back_from_its_word() {
        let required: u8 = kani::any();
        let which: usize = kani::any();
        kani::assume(which <= ALL.len());
        let refused = ALL.get(which).copied();
        assert!(Now { required, refused }.set(), "the work is kept");
        let back = Now::get();
        kani::cover!(back.refused.is_none(), "nothing refused");
        kani::cover!(back.refused.is_some(), "a guarantee refused");
        assert!(
            back.required == required && back.refused.map(bit) == refused.map(bit),
            "the work comes back as it was"
        );
    }
}
