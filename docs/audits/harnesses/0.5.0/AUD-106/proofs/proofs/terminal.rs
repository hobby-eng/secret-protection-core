
#[cfg(kani)]
mod proofs {
    use super::{Node, NodeCells};

    /// Two terminals' nodes, any numbers: their six halves are the same exactly when the nodes
    /// are, so no terminal is taken for another.
    #[kani::proof]
    #[kani::unwind(26)]
    fn one_node_for_six_halves() {
        let (a, b): (Node, Node) = (kani::any(), kani::any());
        let same = a == b;
        let cells = NodeCells::new();
        cells.store(a);
        let halves = NodeCells::halves(b);
        kani::cover!(same, "one node");
        kani::cover!(!same, "two nodes");
        assert!((cells.load() == halves) == same, "the same halves for the same node alone");
    }
}
