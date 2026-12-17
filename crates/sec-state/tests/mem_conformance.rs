//! The shared conformance suite against the in-memory store (always runs).

sec_state::sec_state_conformance_tests!(sec_state::conformance::mem_factory);

#[test]
fn every_case_is_listed_once() {
    let names: std::collections::BTreeSet<&str> = sec_state::conformance::CASES
        .iter()
        .map(|(n, _)| *n)
        .collect();
    assert_eq!(names.len(), sec_state::conformance::CASES.len());
    assert!(names.len() >= 29);
}
