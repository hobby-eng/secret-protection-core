
#[cfg(kani)]
mod proofs {
    use super::Options;

    /// Every value of the options comes back from its bits.
    #[kani::proof]
    fn options_come_back_from_their_bits() {
        let options = Options {
            file_locks: kani::any(),
            sendmsg: kani::any(),
            dynamic_code: kani::any(),
            microsoft_signed: kani::any(),
            own_signals: kani::any(),
            lock_all: kani::any(),
            all_threads: kani::any(),
            leave_terminal: kani::any(),
            memory_mib: kani::any(),
        };
        kani::cover!(options.memory_mib == u32::MAX, "the largest memory limit");
        assert!(
            Options::from_bits(options.to_bits()) == options,
            "the options come back"
        );
    }

    /// Any 64 bits come back exactly when they set none that no option has: bits 8 to 15 and 48
    /// to 63. By this a worker refuses a setting it does not know.
    #[kani::proof]
    fn unknown_bits_do_not_come_back() {
        let bits: u64 = kani::any();
        let known = bits & 0xFF00 == 0 && bits >> 48 == 0;
        kani::cover!(known, "bits that options have");
        kani::cover!(!known, "a bit that none has");
        assert!(
            (Options::from_bits(bits).to_bits() == bits) == known,
            "exactly the known bits come back"
        );
    }
}
