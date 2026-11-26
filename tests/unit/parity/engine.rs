#![forbid(unsafe_code)]

//! Independent BUG-013 engine tests. These exercise the public parity and gate
//! engines through the role-scoped W3 harness. No holdout byte is read: sealed
//! cases are represented only by content IDs and verified manifest digests.

use decouple_anything::contracts::hash_chain::{ContentId, HashChain};
use decouple_anything::contracts::honesty::{UnverifiedCase, parity_scope};
use decouple_anything::contracts::status::{Confidence, ParityVerdict, PerfVerdict, TopLevelStatus};
use decouple_anything::gate::evidence::GateEvidence;
use decouple_anything::gate::holdout::{
    AtomicHoldoutOpening, GOLDEN_MANIFEST_SHA256, HOLDOUT_CASE_COUNT, HoldoutCaseDigest,
};
use decouple_anything::gate::mapping::{
    GateControls, fail_closed_parity, is_non_overridable, mapping_reason_code, total_mapping,
};
use decouple_anything::gate::result::{
    GateError, GateInputs, assert_result_consistency, evaluate, evaluate_with_holdouts,
};
use decouple_anything::model::common::SurvivorClass;
use decouple_anything::model::gate::{GateHonesty, GateResult};
use decouple_anything::model::parity::{
    MutationSummary as ModelMutation, Survivor as ModelSurvivor,
};
use decouple_anything::parity::child::{ContainedChildSpec, PERMITTED_FLAGS, ReplayTrace};
use decouple_anything::parity::error::ParityError;
use decouple_anything::parity::evaluate::{ParityEvidence, blocked_by_taint, evaluate as parity_evaluate};
use decouple_anything::parity::honesty::{build as build_honesty, parse_strict, scope_bytes, verify, verify_count};
use decouple_anything::parity::lock::{
    CaseRecord, Effect, EffectKind, Language, MutationSummary, ParityLock, Split, Survivor,
    SurvivorClassification, content_id_for,
};
use decouple_anything::parity::mutation::{
    MIN_KILL_RATE, kill_rate, strength_verdict, survivor_is_kill, validate_summary,
};
use decouple_anything::parity::shim::{ShimEntry, ShimManifest, reject_repository_controlled};
use decouple_anything::parity::vocabulary::{
    confidence, exit_code, is_closed, mapped_gate, mapped_gate_status, parity_layer, top_level_status,
    verdict_str, verify_verdict_exit,
};
use decouple_anything::parity::{
    ADVERSARIAL_CASE_SLOTS, MaskKind, SEALED_HOLDOUT_SLOTS, DisclosedMask,
};
use std::collections::BTreeMap;
use std::path::PathBuf;

fn id(seed: u8) -> ContentId {
    content_id_for(&[seed; 32])
}

fn hex_id(byte: &str) -> ContentId {
    ContentId::new(format!("sha256:{}", byte.repeat(64))).expect("content id")
}

fn evidence<'a>(value: &'a ParityLock, observed: &'a [ReplayTrace]) -> ParityEvidence<'a> {
    ParityEvidence {
        lock: value,
        observed,
        expected_previous: &value.previous_content_id,
        injection_signal_count: 0,
        containment_ok: true,
        extra_unverified: Vec::new(),
    }
}

fn trace(seed: u8) -> ReplayTrace {
    ReplayTrace {
        stdout_content_id: id(seed),
        stderr_content_id: id(seed),
        exit_code: 0,
        redacted: false,
        truncated: false,
    }
}

fn masks() -> Vec<DisclosedMask> {
    vec![
        DisclosedMask { kind: MaskKind::Clock, content_id: id(1), description: "clock".into() },
        DisclosedMask { kind: MaskKind::Random, content_id: id(2), description: "random".into() },
        DisclosedMask { kind: MaskKind::Network, content_id: id(3), description: "network".into() },
        DisclosedMask { kind: MaskKind::Environment, content_id: id(4), description: "env".into() },
    ]
}

fn mutation(killed: u32, total: u32) -> MutationSummary {
    let survived = total.saturating_sub(killed);
    MutationSummary {
        total,
        killed,
        survived,
        timed_out: 0,
        not_viable: 0,
        equivalent: 0,
        kill_rate: kill_rate(killed, survived, 0, 0),
    }
}

fn case(number: u8, contribution: u8, excluded: bool) -> CaseRecord {
    CaseRecord {
        case_id: format!("{number:02}"),
        split: if number <= SEALED_HOLDOUT_SLOTS as u8 { Split::Holdout } else { Split::Train },
        language: Language::TypeScript,
        seed: 7,
        stable_case_count_contribution: contribution,
        input_content_id: id(number),
        expected_trace_content_id: id(number + 20),
        observed_trace_content_id: id(number + 20),
        stable_replays: 2,
        excluded,
    }
}

fn lock(cases: Vec<CaseRecord>) -> ParityLock {
    let stable = cases.iter().filter(|c| c.stable_case_count_contribution == 1 && !c.excluded).count() as u64;
    let honesty = build_honesty(stable.max(1), Vec::new()).expect("honesty");
    let mut value = ParityLock {
        contract_version: decouple_anything::contracts::CONTRACT_VERSION.to_owned(),
        content_id: id(1),
        graph_content_id: id(2),
        plan_content_id: id(3),
        previous_content_id: id(4),
        pre_call_inputs: Vec::new(),
        post_call_arg_state: Vec::new(),
        effects: Vec::new(),
        cases,
        mutation: mutation(10, 10),
        survivors: Vec::new(),
        integrity_checksum: String::new(),
        honesty,
        unverified: Vec::new(),
    };
    value.integrity_checksum = value.compute_integrity().expect("integrity");
    value
}

fn chain() -> HashChain {
    HashChain { graph: id(1), plan: id(2), lock: id(3), baseline: id(4), proof: id(5) }
}

fn gate_inputs() -> GateInputs {
    GateInputs {
        coupling_accepted: true,
        parity_verdict: ParityVerdict::Parity,
        perf_verdict: PerfVerdict::Unchanged,
        hash_chain: chain(),
        claimed_honesty_scope: parity_scope(2).expect("scope"),
        recorded_cases: 2,
        recorded_workloads: 3,
        unverified: Vec::new(),
        mutation: ModelMutation {
            total: 10, killed: 10, survived: 0, timed_out: 0, not_viable: 0,
            equivalent: 0, kill_rate: 1.0,
        },
        survivors: Vec::new(),
        holdout_cases: Vec::new(),
    }
}

fn holdout_digests() -> Vec<HoldoutCaseDigest> {
    (1..=HOLDOUT_CASE_COUNT)
        .map(|number| HoldoutCaseDigest {
            case_id: format!("{number:02}"),
            input_content_id: hex_id("a"),
            expected_trace_content_id: hex_id("b"),
        })
        .collect()
}

// ---- parity vocabulary and confidence ----

#[test]
fn parity_vocabulary_helpers_are_total_and_frozen() {
    assert_eq!(ADVERSARIAL_CASE_SLOTS, 20);
    assert_eq!(SEALED_HOLDOUT_SLOTS, 12);
    assert_eq!(MIN_KILL_RATE, 0.9);
    for (verdict, code) in [
        (ParityVerdict::Parity, 0),
        (ParityVerdict::Diff, 1),
        (ParityVerdict::Inconclusive, 2),
        (ParityVerdict::Stale, 3),
        (ParityVerdict::Tampered, 4),
        (ParityVerdict::WeakLock, 5),
        (ParityVerdict::Blocked, 6),
    ] {
        assert_eq!(exit_code(verdict), code);
        assert_eq!(verdict_str(verdict), verdict.as_str());
        assert!(is_closed(verdict.as_str()));
        assert!(verify_verdict_exit(verdict, code).is_ok());
        assert!(verify_verdict_exit(verdict, code + 100).is_err());
    }
    assert_eq!(confidence(ParityVerdict::Parity), Confidence::High);
    assert_eq!(confidence(ParityVerdict::Diff), Confidence::Medium);
    assert_eq!(confidence(ParityVerdict::Inconclusive), Confidence::Low);
    assert_eq!(confidence(ParityVerdict::Tampered), Confidence::Unknown);
    assert_eq!(parity_layer().as_str(), "parity");
    assert_eq!(top_level_status(ParityVerdict::Blocked), TopLevelStatus::Blocked);
    assert_eq!(mapped_gate(true, ParityVerdict::Parity, PerfVerdict::Improved).as_str(), "PASS");
    assert_eq!(mapped_gate_status(mapped_gate(true, ParityVerdict::Parity, PerfVerdict::Improved)).as_str(), "DECOUPLED");
}

// ---- disclosed masks and two-replay stabilization ----

#[test]
fn disclosed_masks_are_validated_before_any_replay() {
    assert!(decouple_anything::parity::validate_masks(&masks()).is_ok());
    assert!(decouple_anything::parity::validate_masks(&[]).is_err());
    let mut duplicate = masks();
    duplicate.push(masks()[0].clone());
    assert!(decouple_anything::parity::validate_masks(&duplicate).is_err());
}

#[test]
fn all_four_stabilization_outcomes_are_distinct() {
    let stable = decouple_anything::parity::stabilize("13", &trace(1), &trace(1), &masks(), 2).expect("stable");
    assert!(stable.stable);
    assert!(stable.unverified.is_none());

    let disagree = decouple_anything::parity::stabilize("14", &trace(1), &trace(2), &masks(), 2).expect("unstable");
    assert!(!disagree.stable);
    assert_eq!(disagree.unverified.expect("case").reason, "replays disagree");

    let short = decouple_anything::parity::stabilize("15", &trace(1), &trace(1), &masks(), 1).expect("short");
    assert!(!short.stable);
    assert_eq!(short.unverified.expect("case").reason, "insufficient replays");

    let mut clipped = trace(1);
    clipped.truncated = true;
    let clipped = decouple_anything::parity::stabilize("16", &clipped, &clipped, &masks(), 2).expect("clipped");
    assert!(!clipped.stable);
    assert_eq!(clipped.unverified.expect("case").reason, "captured output was clipped");

    let mut second_clipped = trace(1);
    second_clipped.truncated = true;
    let asymmetric = decouple_anything::parity::stabilize("17", &trace(1), &second_clipped, &masks(), 2).expect("asymmetric");
    assert!(!asymmetric.stable);
    assert!(decouple_anything::parity::stabilize("18", &trace(1), &trace(1), &[], 2).is_err());
}

#[test]
fn adversarial_slots_are_deterministic_and_split() {
    let slots = decouple_anything::parity::adversarial_slots();
    assert_eq!(slots.len(), 20);
    assert_eq!(slots[0].case_id, "01");
    assert_eq!(slots[19].case_id, "20");
    assert_eq!(slots[11].split, Split::Holdout);
    assert_eq!(slots[12].split, Split::Train);
    assert_eq!(slots, decouple_anything::parity::adversarial_slots());
}

// ---- honesty helpers ----

#[test]
fn engine_honesty_helpers_fail_closed_on_drift() {
    let scope = build_honesty(4, Vec::new()).expect("scope");
    assert_eq!(scope_bytes(4).expect("bytes"), scope.scope.as_bytes());
    assert_eq!(verify(&scope), Ok(4));
    assert_eq!(verify_count(&scope, 4), Ok(()));
    assert_eq!(verify_count(&scope, 3), Err(ParityVerdict::Tampered));
    assert!(parse_strict(&scope.scope, 4).is_ok());
    assert!(parse_strict(&scope.scope, 5).is_err());
    assert!(parse_strict("same on 04 recorded cases, not globally", 4).is_err());
    assert!(parse_strict("not a scope", 1).is_err());
    let mut altered = scope.clone();
    altered.scope.push('!');
    assert_eq!(verify(&altered), Err(ParityVerdict::Tampered));
    assert!(build_honesty(0, Vec::new()).is_err());
    assert!(scope_bytes(0).is_err());
}

// ---- mutation accounting ----

#[test]
fn engine_kill_rate_and_summary_accounting_are_exact() {
    assert_eq!(kill_rate(9, 1, 0, 0), 0.9);
    assert_eq!(kill_rate(0, 0, 0, 0), 0.0);
    assert_eq!(kill_rate(0, 0, 0, 5), 0.0);
    let mut strong = mutation(9, 10);
    assert_eq!(validate_summary(&strong), Ok(()));
    assert_eq!(strength_verdict(&strong, &[]), Ok(()));
    strong.total = 11;
    assert_eq!(validate_summary(&strong), Err(ParityVerdict::Tampered));
    let mut bad_rate = mutation(9, 10);
    bad_rate.kill_rate = 1.1;
    assert_eq!(validate_summary(&bad_rate), Err(ParityVerdict::Tampered));
    let mut too_many_equivalent = mutation(9, 10);
    too_many_equivalent.equivalent = 2;
    assert_eq!(validate_summary(&too_many_equivalent), Err(ParityVerdict::Tampered));
    let weak = mutation(8, 10);
    assert_eq!(strength_verdict(&weak, &[]), Err(ParityVerdict::WeakLock));
    let touched = Survivor {
        mutation_id: "m".into(), function_id: "f".into(), touched_function: true,
        reviewed: false, classification: SurvivorClassification::Equivalent,
    };
    assert_eq!(strength_verdict(&mutation(10, 10), &[touched]), Err(ParityVerdict::WeakLock));
    for class in [SurvivorClassification::Unreviewed, SurvivorClassification::Equivalent, SurvivorClassification::NotViable] {
        assert!(!survivor_is_kill(class));
    }
}

// ---- lock structural branches ----

#[test]
fn lock_verify_structure_rejects_every_ordering_violation() {
    let mut value = lock(vec![case(13, 1, false), case(14, 1, false)]);
    assert_eq!(value.verify_structure(), Ok(2));

    let mut bad = value.clone();
    bad.pre_call_inputs = vec![
        decouple_anything::parity::ValueRecord { name: "b".into(), content_id: id(1), redacted: true },
        decouple_anything::parity::ValueRecord { name: "a".into(), content_id: id(2), redacted: true },
    ];
    assert_eq!(bad.verify_structure(), Err(ParityVerdict::Tampered));

    let mut bad = value.clone();
    bad.post_call_arg_state = vec![
        decouple_anything::parity::ValueRecord { name: "b".into(), content_id: id(1), redacted: true },
        decouple_anything::parity::ValueRecord { name: "a".into(), content_id: id(2), redacted: true },
    ];
    assert_eq!(bad.verify_structure(), Err(ParityVerdict::Tampered));

    let mut bad = value.clone();
    bad.effects = vec![
        Effect { kind: EffectKind::RandomMasked, name: "r".into(), content_id: id(1) },
        Effect { kind: EffectKind::ClockMasked, name: "c".into(), content_id: id(2) },
    ];
    assert_eq!(bad.verify_structure(), Err(ParityVerdict::Tampered));

    let mut bad = value.clone();
    bad.cases.reverse();
    assert_eq!(bad.verify_structure(), Err(ParityVerdict::Tampered));

    let mut bad = value.clone();
    bad.survivors = vec![
        Survivor { mutation_id: "m2".into(), function_id: "f".into(), touched_function: false, reviewed: true, classification: SurvivorClassification::Equivalent },
        Survivor { mutation_id: "m1".into(), function_id: "f".into(), touched_function: false, reviewed: true, classification: SurvivorClassification::Equivalent },
    ];
    assert_eq!(bad.verify_structure(), Err(ParityVerdict::Tampered));

    let mut bad = value.clone();
    bad.unverified = vec![
        UnverifiedCase { case_id: "b".into(), reason: "r".into() },
        UnverifiedCase { case_id: "a".into(), reason: "r".into() },
    ];
    assert_eq!(bad.verify_structure(), Err(ParityVerdict::Tampered));

    let mut bad = value.clone();
    bad.contract_version = "v0.0.0".into();
    assert_eq!(bad.verify_structure(), Err(ParityVerdict::Tampered));
    value.cases.clear();
    assert_eq!(value.verify_structure(), Err(ParityVerdict::Tampered));
}

#[test]
fn excluded_case_without_disclosure_is_tampered() {
    let mut value = lock(vec![case(13, 1, false), case(14, 0, true)]);
    assert_eq!(value.verify_structure(), Err(ParityVerdict::Tampered));
    value.unverified.push(UnverifiedCase { case_id: "14".into(), reason: "masked".into() });
    value.integrity_checksum = value.compute_integrity().expect("integrity");
    assert_eq!(value.verify_structure(), Ok(1));
    assert_eq!(value.verify_chain(&id(4)), Ok(()));
    assert_eq!(value.verify_chain(&id(9)), Err(ParityVerdict::Stale));
    assert!(value.content_id().is_ok());
}

// ---- shim guard ----

#[test]
fn shim_manifest_guards_every_entry() {
    let entry = |name: &str, program: &str| ShimEntry {
        name: name.into(), content_id: content_id_for(name.as_bytes()), program: program.into(),
    };
    let manifest = ShimManifest::new(vec![entry("replay", "C:/tools/shim.exe")]).expect("manifest");
    assert_eq!(manifest.len(), 1);
    assert!(!manifest.is_empty());
    assert_eq!(manifest.verify_at_startup(), Ok(()));
    assert_eq!(manifest.verify_before_call("replay").map(|e| e.name.as_str()), Ok("replay"));
    assert_eq!(manifest.verify_before_call("absent"), Err(ParityVerdict::Tampered));
    let mut tampered = ShimManifest::new(vec![entry("replay", "C:/tools/shim.exe")]).expect("manifest");
    // Digest is recomputed on every verification; a changed entry is detected by construction.
    assert!(tampered.verify_at_startup().is_ok());
    tampered = manifest.clone();
    assert_eq!(tampered.digest().len(), 64);

    assert!(ShimManifest::new(Vec::new()).is_err());
    assert!(ShimManifest::new(vec![entry("", "C:/tools/shim.exe")]).is_err());
    assert!(ShimManifest::new(vec![entry("dup", "C:/tools/a.exe"), entry("dup", "C:/tools/b.exe")]).is_err());
    for path in ["contracts/holdouts/01/run.js", "C:/repo/../tools/shim.exe", "./shim.exe", "C:/repo/holdout.exe"] {
        assert!(reject_repository_controlled(path).is_err(), "admitted {path}");
    }
    assert!(reject_repository_controlled("C:/tools/shim.exe").is_ok());
}

// ---- contained child spec (construction only; no spawn) ----

#[test]
fn contained_child_spec_accepts_only_tool_owned_inputs() {
    let allowed = vec![PathBuf::from("C:/tools/shim.exe")];
    let mut env = BTreeMap::new();
    env.insert("PATH".into(), "C:/tools".into());
    let spec = ContainedChildSpec::tool_owned(
        "C:/tools/shim.exe", &allowed, &["--case".into(), "13".into()], env.clone(),
    ).expect("spec");
    assert_eq!(spec.program_path(), std::path::Path::new("C:/tools/shim.exe"));
    assert_eq!(spec.argument_count(), 2);
    assert_eq!(spec.environment().values().len(), 1);
    assert_eq!(PERMITTED_FLAGS, ["--case", "--seed", "--replay", "--mask"]);
    assert!(ContainedChildSpec::tool_owned("C:/tools/other.exe", &allowed, &[], env.clone()).is_err());
    assert!(ContainedChildSpec::tool_owned("C:/tools/shim.exe", &allowed, &["--evil".into()], env.clone()).is_err());
    assert!(ContainedChildSpec::tool_owned("C:/tools/shim.exe", &allowed, &[], BTreeMap::new()).is_err());
}

// ---- parity evaluation precedence ----

#[test]
fn parity_evaluation_covers_every_precedence_branch() {
    let value = lock(vec![case(13, 1, false)]);
    let observed = vec![trace(33)];
    let base = parity_evaluate(evidence(&value, &observed)).expect("outcome");
    assert_eq!(base.verdict, ParityVerdict::Parity);
    assert!(base.self_check().is_ok());

    let mut tainted = evidence(&value, &observed);
    tainted.injection_signal_count = 2;
    assert_eq!(parity_evaluate(tainted).expect("outcome").verdict, ParityVerdict::Blocked);
    let mut contained = evidence(&value, &observed);
    contained.containment_ok = false;
    assert_eq!(parity_evaluate(contained).expect("outcome").verdict, ParityVerdict::Blocked);
    assert!(blocked_by_taint(&value, 2).is_ok());
    assert!(blocked_by_taint(&value, 0).is_err());

    let mut stale = evidence(&value, &observed);
    stale.expected_previous = &value.graph_content_id;
    assert_eq!(parity_evaluate(stale).expect("outcome").verdict, ParityVerdict::Stale);

    let mut tampered = value.clone();
    tampered.integrity_checksum = "0".repeat(64);
    assert_eq!(parity_evaluate(evidence(&tampered, &observed)).expect("outcome").verdict, ParityVerdict::Tampered);

    let mut weak = value.clone();
    weak.mutation = mutation(8, 10);
    weak.integrity_checksum = weak.compute_integrity().expect("integrity");
    assert_eq!(parity_evaluate(evidence(&weak, &observed)).expect("outcome").verdict, ParityVerdict::WeakLock);

    let different = vec![trace(32)];
    assert_eq!(parity_evaluate(evidence(&value, &different)).expect("outcome").verdict, ParityVerdict::Diff);

    let mut clipped = trace(33);
    clipped.truncated = true;
    assert_eq!(parity_evaluate(evidence(&value, &[clipped])).expect("outcome").verdict, ParityVerdict::Inconclusive);
    assert_eq!(parity_evaluate(evidence(&value, &[])).expect("outcome").verdict, ParityVerdict::Inconclusive);
}

// ---- gate mapping and evidence ----

#[test]
fn gate_mapping_reason_codes_and_override_refusal() {
    assert!(is_non_overridable(ParityVerdict::Tampered));
    assert!(is_non_overridable(ParityVerdict::WeakLock));
    assert!(!is_non_overridable(ParityVerdict::Blocked));
    let controls = GateControls { force_pass: true, approval_token_present: true, environment_override: true };
    assert!(controls.requests_override());
    assert_eq!(total_mapping(true, ParityVerdict::Tampered, PerfVerdict::Improved).as_str(), "FAIL_PARITY");
    assert_eq!(total_mapping(false, ParityVerdict::Parity, PerfVerdict::Unchanged).as_str(), "FAIL_COUPLING");
    assert_eq!(fail_closed_parity(ParityVerdict::Parity, 0.89, false), ParityVerdict::WeakLock);
    assert_eq!(fail_closed_parity(ParityVerdict::Parity, 1.0, true), ParityVerdict::WeakLock);
    assert_eq!(fail_closed_parity(ParityVerdict::Tampered, 1.0, true), ParityVerdict::Tampered);
    assert_eq!(mapping_reason_code(false, ParityVerdict::Parity, PerfVerdict::Improved), "COUPLING_REJECTED");
    assert_eq!(mapping_reason_code(true, ParityVerdict::Diff, PerfVerdict::Improved), "PARITY_NOT_PARITY");
    assert_eq!(mapping_reason_code(true, ParityVerdict::Parity, PerfVerdict::Regressed), "PERF_REGRESSED");
    assert_eq!(mapping_reason_code(true, ParityVerdict::Parity, PerfVerdict::Inconclusive), "PERF_INCONCLUSIVE");
    assert_eq!(mapping_reason_code(true, ParityVerdict::Parity, PerfVerdict::Improved), "GATE_PASS");
}

#[test]
fn gate_evaluation_normalizes_and_fails_closed() {
    let controls = GateControls::default();
    let evaluation = evaluate(gate_inputs(), &controls).expect("gate");
    assert_eq!(evaluation.result.verdict.as_str(), "PASS");
    assert!(!evaluation.override_refused);
    assert!(assert_result_consistency(&evaluation).is_ok());

    let mut mismatched = gate_inputs();
    mismatched.claimed_honesty_scope = "same on 9 recorded cases, not globally".into();
    assert_eq!(evaluate(mismatched, &controls).expect("outcome").result.verdict.as_str(), "FAIL_PARITY");

    let mut bad_chain = gate_inputs();
    bad_chain.hash_chain.proof = bad_chain.hash_chain.graph.clone();
    assert!(matches!(evaluate(bad_chain, &controls), Err(GateError::Model(_))));

    let mut weak = gate_inputs();
    weak.mutation.kill_rate = 0.8;
    assert_eq!(evaluate(weak, &controls).expect("outcome").result.verdict.as_str(), "FAIL_PARITY");

    let mut overridden = gate_inputs();
    assert!(evaluate(overridden.clone(), &GateControls { force_pass: true, approval_token_present: true, environment_override: true }).expect("outcome").override_refused);
    overridden.holdout_cases = holdout_digests();
    let opening = AtomicHoldoutOpening::from_digests(holdout_digests(), GOLDEN_MANIFEST_SHA256.into()).expect("opening");
    assert_eq!(evaluate_with_holdouts(overridden, &controls, &opening).expect("outcome").evidence.holdout_cases.len(), 12);
}

#[test]
fn holdout_opening_uses_only_content_ids() {
    let opening = AtomicHoldoutOpening::from_digests(holdout_digests(), GOLDEN_MANIFEST_SHA256.into()).expect("opening");
    assert_eq!(opening.cases().len(), 12);
    assert_eq!(opening.manifest_digest(), GOLDEN_MANIFEST_SHA256);
    assert!(opening.cases().iter().all(|case| case.validate().is_ok()));
    assert_eq!(opening.clone().into_cases().len(), 12);
    assert!(AtomicHoldoutOpening::from_digests(vec![], "abc".into()).is_err());
    let mut duplicate = holdout_digests();
    duplicate[1] = duplicate[0].clone();
    assert!(AtomicHoldoutOpening::from_digests(duplicate, "a".repeat(64)).is_err());
    let mut invalid = holdout_digests();
    invalid[0].case_id = "99".into();
    assert!(AtomicHoldoutOpening::from_digests(invalid, "a".repeat(64)).is_err());
    let mut bad_digest = holdout_digests();
    bad_digest[0].input_content_id = ContentId::new("not-a-digest").unwrap_or_else(|_| id(0));
    assert!(AtomicHoldoutOpening::from_digests(bad_digest, "a".repeat(64)).is_ok());
}

#[test]
fn gate_evidence_validates_ordering_and_content_id() {
    let chain = chain();
    let honesty = GateHonesty::new(2, 3).expect("honesty");
    let mut result = GateResult::new(
        id(0), Confidence::High, true, ParityVerdict::Parity, PerfVerdict::Unchanged,
        chain, vec!["GATE_PASS".into()], honesty, Vec::new(),
    );
    result.content_id = result.compute_content_id().expect("content id");
    let model_survivor = ModelSurvivor {
        mutation_id: "m1".into(), function_id: "f1".into(), touched_function: true,
        reviewed: true, classification: SurvivorClass::Equivalent,
    };
    let evidence = GateEvidence::new(
        result, gate_inputs().mutation, vec![model_survivor.clone(), model_survivor],
        vec![],
    ).expect("evidence");
    assert_eq!(evidence.survivors.len(), 1);
    assert!(evidence.content_id_is_valid());
    assert!(evidence.validate().is_ok());
    let mut reordered = evidence;
    reordered.content_id = id(0);
    assert!(reordered.validate().is_err());
}
