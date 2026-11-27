#![forbid(unsafe_code)]

//! Additional BUG-013 coverage tests for `src/parity/**` and `src/gate/**`.
//! Holdout-like bytes are synthetic fixtures written by this test into a temp
//! directory; no sealed holdout byte is read or re-recorded.

use std::fs;
use std::path::{Path, PathBuf};

use decouple_anything::contracts::hash_chain::{ContentId, HashChain};
use decouple_anything::contracts::honesty::{UnverifiedCase, parity_scope};
use decouple_anything::contracts::status::{Confidence, ParityVerdict, PerfVerdict};
use decouple_anything::gate::evidence::GateEvidence;
use decouple_anything::gate::holdout::{
    GOLDEN_MANIFEST_RELATIVE, HOLDOUT_CASE_COUNT, HOLDOUT_FILE_COUNT, HoldoutCaseDigest,
    open_sealed_holdouts, open_with_frozen_seal, verify_manifest_seal,
};
use decouple_anything::gate::mapping::GateControls;
use decouple_anything::gate::result::{
    GateInputs, assert_result_consistency, evaluate, evaluate_under_lock,
};
use decouple_anything::model::common::SurvivorClass;
use decouple_anything::model::gate::{GateHonesty, GateResult};
use decouple_anything::model::jcs::sha256_hex;
use decouple_anything::model::parity::{MutationSummary as ModelMutation, Survivor as ModelSurvivor};
use decouple_anything::parity::child::{ContainedChildSpec, PERMITTED_FLAGS};
use decouple_anything::parity::evaluate::{ParityEvidence, evaluate as parity_evaluate};
use decouple_anything::parity::lock::{
    CaseRecord, Effect, EffectKind, Language, ParityLock, Split, Survivor,
    SurvivorClassification, ValueRecord, content_id_for,
};
use decouple_anything::parity::mutation::{survivor_is_kill, validate_summary};
use decouple_anything::parity::shim::{ShimEntry, ShimManifest, reject_repository_controlled};
use decouple_anything::security::capability::WorktreeDir;
use decouple_anything::security::promotion::GlobalPromotionLock;

#[test]
fn coverage_module_is_attached_to_the_product_test_target() {
    assert_eq!(decouple_anything::parity::ADVERSARIAL_CASE_SLOTS, 20);
}

fn id(seed: u8) -> ContentId {
    content_id_for(&[seed; 32])
}

fn hex_id(byte: &str) -> ContentId {
    ContentId::new(format!("sha256:{}", byte.repeat(64))).expect("content id")
}

fn chain() -> HashChain {
    HashChain { graph: id(1), plan: id(2), lock: id(3), baseline: id(4), proof: id(5) }
}

fn gate_result() -> GateResult {
    let honesty = GateHonesty::new(2, 3).expect("honesty");
    let mut result = GateResult::new(
        id(0), Confidence::High, true, ParityVerdict::Parity, PerfVerdict::Unchanged,
        chain(), vec!["GATE_PASS".into()], honesty, Vec::new(),
    );
    result.content_id = result.compute_content_id().expect("content id");
    result
}

fn model_mutation() -> ModelMutation {
    ModelMutation {
        total: 10, killed: 10, survived: 0, timed_out: 0, not_viable: 0,
        equivalent: 0, kill_rate: 1.0,
    }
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
        mutation: model_mutation(),
        survivors: Vec::new(),
        holdout_cases: Vec::new(),
    }
}

fn model_survivor(id: &str) -> ModelSurvivor {
    ModelSurvivor {
        mutation_id: id.into(), function_id: "f".into(), touched_function: true,
        reviewed: true, classification: SurvivorClass::Equivalent,
    }
}

fn digest_case(id: &str) -> HoldoutCaseDigest {
    HoldoutCaseDigest {
        case_id: id.into(), input_content_id: hex_id("a"),
        expected_trace_content_id: hex_id("b"),
    }
}

#[test]
fn gate_evidence_validate_detects_ordering_and_invalid_cases() {
    let survivor = model_survivor("m1");
    let case = digest_case("01");
    let mut evidence = GateEvidence::new(
        gate_result(), model_mutation(), vec![survivor.clone()], vec![case.clone()],
    ).expect("evidence");
    assert!(evidence.validate().is_ok());

    let mut unsorted_survivors = evidence.clone();
    unsorted_survivors.survivors.insert(0, model_survivor("m0"));
    unsorted_survivors.survivors.swap(0, 1);
    assert!(unsorted_survivors.validate().is_err());

    let mut unsorted_cases = evidence.clone();
    unsorted_cases.holdout_cases.push(digest_case("00"));
    assert!(unsorted_cases.validate().is_err());

    evidence.holdout_cases[0].case_id = "99".into();
    assert!(evidence.validate().is_err());
}

#[test]
fn gate_evaluate_normalizes_duplicates_and_honors_lock() {
    let mut inputs = gate_inputs();
    inputs.unverified = vec![
        UnverifiedCase { case_id: "01".into(), reason: "r".into() },
        UnverifiedCase { case_id: "01".into(), reason: "r".into() },
    ];
    inputs.survivors = vec![model_survivor("m1"), model_survivor("m1")];
    inputs.holdout_cases = vec![digest_case("01"), digest_case("01")];
    let controls = GateControls::default();
    let evaluation = evaluate(inputs.clone(), &controls).expect("evaluate");
    assert_eq!(evaluation.result.unverified.len(), 1);
    assert_eq!(evaluation.evidence.survivors.len(), 1);
    assert_eq!(evaluation.evidence.holdout_cases.len(), 1);
    assert!(assert_result_consistency(&evaluation).is_ok());

    let lock = GlobalPromotionLock::new();
    let locked = evaluate_under_lock(inputs, &controls, &lock).expect("under lock");
    assert!(assert_result_consistency(&locked).is_ok());

    let mut non_overridable = gate_inputs();
    non_overridable.parity_verdict = ParityVerdict::Tampered;
    let tampered = evaluate(non_overridable, &controls).expect("tampered");
    assert_eq!(tampered.result.verdict.as_str(), "FAIL_PARITY");
}

fn write_fixture(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() { fs::create_dir_all(parent).expect("mkdir"); }
    fs::write(path, bytes).expect("write");
}

fn synthetic_manifest(root: &Path) -> String {
    let mut lines = Vec::new();
    for number in 1..=HOLDOUT_CASE_COUNT {
        let case = format!("{number:02}");
        for (filename, body) in [
            ("expected-trace.json", format!("trace-{case}")),
            ("manifest.json", format!("case-manifest-{case}")),
            ("monolith.ts", format!("monolith-{case}")),
        ] {
            let relative = format!("contracts/holdouts/{case}/{filename}");
            write_fixture(&root.join(&relative), body.as_bytes());
            lines.push(format!("{}  {}", sha256_hex(body.as_bytes()), relative));
        }
    }
    let manifest = format!("{}\n", lines.join("\n"));
    write_fixture(&root.join(GOLDEN_MANIFEST_RELATIVE), manifest.as_bytes());
    sha256_hex(manifest.as_bytes())
}

#[test]
fn synthetic_seal_opening_covers_runtime_paths_without_holdout_bytes() {
    let temp = tempfile::tempdir().expect("tempdir");
    let digest = synthetic_manifest(temp.path());
    let directory = WorktreeDir::open(temp.path()).expect("capability");
    let entries = verify_manifest_seal(&directory, &digest).expect("seal");
    assert_eq!(entries.len(), HOLDOUT_FILE_COUNT);
    assert!(entries.iter().all(|entry| entry.case_id().len() == 2 && entry.hex().len() == 64));
    let opening = open_sealed_holdouts(&directory, &digest).expect("open");
    assert_eq!(opening.cases().len(), HOLDOUT_CASE_COUNT);
    assert_eq!(opening.manifest_digest(), digest);

    let wrong = "1".repeat(64);
    assert!(verify_manifest_seal(&directory, &wrong).is_err());
    assert!(verify_manifest_seal(&directory, "abc").is_err());
    assert!(open_sealed_holdouts(&directory, &wrong).is_err());
    assert!(open_with_frozen_seal(&directory).is_err());

    let tampered = temp.path().join("contracts/holdouts/01/monolith.ts");
    write_fixture(&tampered, b"changed-synthetic");
    assert!(open_sealed_holdouts(&directory, &digest).is_err());
}

#[test]
fn malformed_synthetic_manifests_are_refused() {
    let cases = [
        format!("{}  contracts/holdouts/01/../02/monolith.ts\n", "a".repeat(64)),
        format!("{}x  contracts/holdouts/01/monolith.ts\n", "a".repeat(63)),
        format!("{} contracts/holdouts/01/monolith.ts\n", "a".repeat(64)),
        format!("{}  contracts/holdouts/99/monolith.ts\n", "a".repeat(64)),
        format!("{}  contracts/holdouts/01/other.ts\n", "a".repeat(64)),
    ];
    for manifest in cases {
        let temp = tempfile::tempdir().expect("tempdir");
        write_fixture(&temp.path().join(GOLDEN_MANIFEST_RELATIVE), manifest.as_bytes());
        let directory = WorktreeDir::open(temp.path()).expect("capability");
        let digest = sha256_hex(manifest.as_bytes());
        assert!(verify_manifest_seal(&directory, &digest).is_err(), "accepted {manifest:?}");
    }
}

fn parity_case(number: u8) -> CaseRecord {
    CaseRecord {
        case_id: format!("{number:02}"), split: Split::Train,
        language: Language::TypeScript, seed: 1, stable_case_count_contribution: 1,
        input_content_id: id(number), expected_trace_content_id: id(number + 20),
        observed_trace_content_id: id(number + 20), stable_replays: 2, excluded: false,
    }
}

fn parity_lock() -> ParityLock {
    let cases = vec![parity_case(13), parity_case(14)];
    let mut value = ParityLock {
        contract_version: decouple_anything::contracts::CONTRACT_VERSION.into(),
        content_id: id(1), graph_content_id: id(2), plan_content_id: id(3),
        previous_content_id: id(4),
        pre_call_inputs: vec![ValueRecord { name: "a".into(), content_id: id(5), redacted: true }],
        post_call_arg_state: vec![ValueRecord { name: "b".into(), content_id: id(6), redacted: true }],
        effects: vec![Effect { kind: EffectKind::ClockMasked, name: "now".into(), content_id: id(7) }],
        cases,
        mutation: decouple_anything::parity::lock::MutationSummary {
            total: 10, killed: 10, survived: 0, timed_out: 0, not_viable: 0,
            equivalent: 0, kill_rate: 1.0,
        },
        survivors: Vec::new(), integrity_checksum: String::new(),
        honesty: decouple_anything::parity::honesty::build(2, Vec::new()).expect("honesty"),
        unverified: Vec::new(),
    };
    value.integrity_checksum = value.compute_integrity().expect("integrity");
    value
}

#[test]
fn gate_result_additional_fail_closed_branches() {
    let controls = GateControls::default();
    let mut inconclusive = gate_inputs();
    inconclusive.perf_verdict = PerfVerdict::Inconclusive;
    let evaluation = evaluate(inconclusive, &controls).expect("inconclusive");
    assert_eq!(evaluation.result.confidence.as_str(), "unknown");

    let mut bad_survivor = gate_inputs();
    bad_survivor.survivors.push(ModelSurvivor {
        mutation_id: String::new(), function_id: "f".into(), touched_function: false,
        reviewed: true, classification: SurvivorClass::Equivalent,
    });
    assert!(evaluate(bad_survivor, &controls).is_err());

    let mut inconsistent = evaluate(gate_inputs(), &controls).expect("base");
    inconsistent.result.verdict = decouple_anything::contracts::status::GateVerdict::FailPerf;
    assert!(assert_result_consistency(&inconsistent).is_err());
}

#[test]
fn parity_lock_branch_helpers_are_exercised() {
    let mut lock = parity_lock();
    assert_eq!(lock.verify_structure(), Ok(2));

    let mut bad_effect = lock.clone();
    bad_effect.effects.push(Effect { kind: EffectKind::ClockMasked, name: "aaa".into(), content_id: id(8) });
    bad_effect.effects.swap(0, 1);
    assert_eq!(bad_effect.verify_structure(), Err(ParityVerdict::Tampered));

    let mut bad_case = lock.clone();
    bad_case.cases[0].case_id = "1x".into();
    assert_eq!(bad_case.verify_structure(), Err(ParityVerdict::Tampered));

    let mut bad_replay = lock.clone();
    bad_replay.cases[0].stable_replays = 1;
    assert_eq!(bad_replay.verify_structure(), Err(ParityVerdict::Tampered));

    let mut excess = lock.clone();
    excess.cases[0].stable_case_count_contribution = 2;
    assert_eq!(excess.verify_structure(), Err(ParityVerdict::Tampered));

    let mut undisclosed = lock.clone();
    undisclosed.cases[1].excluded = true;
    undisclosed.cases[1].stable_case_count_contribution = 0;
    assert_eq!(undisclosed.verify_structure(), Err(ParityVerdict::Tampered));

    lock.honesty = decouple_anything::parity::honesty::build(3, Vec::new()).expect("honesty");
    lock.integrity_checksum = lock.compute_integrity().expect("integrity");
    assert_eq!(lock.verify_structure(), Err(ParityVerdict::Tampered));
}

#[test]
fn parity_outcome_self_check_is_fail_closed() {
    let lock = parity_lock();
    let trace = decouple_anything::parity::child::ReplayTrace {
        stdout_content_id: id(33), stderr_content_id: id(33), exit_code: 0,
        redacted: false, truncated: false,
    };
    let evidence = ParityEvidence {
        lock: &lock, observed: &[trace], expected_previous: &lock.previous_content_id,
        injection_signal_count: 0, containment_ok: true, extra_unverified: Vec::new(),
    };
    let mut outcome = parity_evaluate(evidence).expect("outcome");
    assert!(outcome.self_check().is_ok());
    outcome.exit_code = 99;
    assert!(outcome.self_check().is_err());
    outcome.exit_code = 0;
    outcome.verdict_token = "NOPE".into();
    assert!(outcome.self_check().is_err());
    outcome.verdict_token = "PARITY".into();
    outcome.layer = decouple_anything::contracts::envelope::Layer::Gate;
    assert!(outcome.self_check().is_err());
    outcome.layer = decouple_anything::contracts::envelope::Layer::Parity;
    outcome.honesty.scope = "same on 9 recorded cases, not globally".into();
    assert!(outcome.self_check().is_err());
}

#[test]
fn shim_and_mutation_guards_cover_remaining_branches() {
    let entry = |name: &str, program: &str| ShimEntry {
        name: name.into(), content_id: content_id_for(name.as_bytes()), program: program.into(),
    };
    assert!(ShimManifest::new(vec![entry("a", "C:/tools/a.exe"), entry("a", "C:/tools/b.exe")]).is_err());
    assert!(ShimManifest::new(vec![entry("", "C:/tools/a.exe")]).is_err());
    assert!(ShimManifest::new(vec![entry("a", "./relative.exe")]).is_err());
    assert!(reject_repository_controlled("C:/repo/holdout/shim.exe").is_err());
    assert!(reject_repository_controlled("C:/tools/a\u{0001}.exe").is_err());
    assert!(reject_repository_controlled("/usr/bin/shim").is_ok());
    assert_eq!(PERMITTED_FLAGS.len(), 4);
    let spec = ContainedChildSpec::tool_owned(
        "C:/tools/shim.exe", &[PathBuf::from("C:/tools/shim.exe")], &["--case".into()],
        std::collections::BTreeMap::new(),
    );
    assert!(spec.is_err());

    let summary = decouple_anything::parity::lock::MutationSummary {
        total: 10, killed: 9, survived: 1, timed_out: 0, not_viable: 0,
        equivalent: 0, kill_rate: 0.9,
    };
    assert!(validate_summary(&summary).is_ok());
    assert!(!survivor_is_kill(SurvivorClassification::Equivalent));
    let survivor = Survivor {
        mutation_id: "m".into(), function_id: "f".into(), touched_function: false,
        reviewed: false, classification: SurvivorClassification::Unreviewed,
    };
    assert_eq!(
        decouple_anything::parity::mutation::strength_verdict(&summary, &[survivor]),
        Ok(())
    );
}

/// DECISION-033 seam: a tool-owned, hash-manifested shim binary is spawned by
/// the contained-child code path. The binary is built by the role-owned harness
/// manifest and is never sourced from the repository under test.
#[test]
fn tool_owned_shim_execute_is_reachable() {
    let target = std::env::var("CARGO_TARGET_DIR").expect("CARGO_TARGET_DIR");
    let binary = if cfg!(windows) { "parity-shim.exe" } else { "parity-shim" };
    let path = PathBuf::from(&target).join("debug").join(binary);
    assert!(path.is_file(), "shim binary absent at {}", path.display());

    let bytes = fs::read(&path).expect("read shim bytes");
    let entry = ShimEntry {
        name: "replay".to_owned(),
        content_id: ContentId::new(format!("sha256:{}", sha256_hex(&bytes))).expect("content id"),
        program: path.to_string_lossy().into_owned(),
    };
    let manifest = ShimManifest::new(vec![entry]).expect("manifest");
    assert_eq!(manifest.verify_at_startup(), Ok(()));
    assert!(manifest.verify_before_call("replay").is_ok());

    let mut environment = std::collections::BTreeMap::new();
    environment.insert(
        "PATH".to_owned(),
        std::env::var("PATH").unwrap_or_else(|_| String::new()),
    );
    let spec = ContainedChildSpec::tool_owned(
        &path.to_string_lossy(),
        &[path.clone()],
        &["--case".to_owned(), "13".to_owned()],
        environment,
    )
    .expect("tool-owned spec");
    let mut budget = decouple_anything::security::SpawnBudget::new();
    let trace = spec.execute(&mut budget).expect("contained replay");
    assert_eq!(trace.exit_code, 0);
    assert!(!trace.redacted);
    assert!(!trace.truncated);
    assert_eq!(budget.used(), 1);
}

/// DECISION-033 test-only entry point: parse a synthetic manifest made from
/// bytes authored by this test. No sealed holdout byte is ever read.
fn parse_synthetic_seal(text: &str) -> bool {
    let temp = tempfile::tempdir().expect("tempdir");
    write_fixture(&temp.path().join(GOLDEN_MANIFEST_RELATIVE), text.as_bytes());
    let directory = WorktreeDir::open(temp.path()).expect("capability");
    let digest = sha256_hex(text.as_bytes());
    verify_manifest_seal(&directory, &digest).is_ok()
}

fn valid_manifest_lines() -> Vec<String> {
    let mut lines = Vec::new();
    for number in 1..=HOLDOUT_CASE_COUNT {
        let case = format!("{number:02}");
        for (filename, body) in [
            ("expected-trace.json", format!("trace-{case}")),
            ("manifest.json", format!("case-manifest-{case}")),
            ("monolith.ts", format!("monolith-{case}")),
        ] {
            let relative = format!("contracts/holdouts/{case}/{filename}");
            lines.push(format!("{}  {}", sha256_hex(body.as_bytes()), relative));
        }
    }
    lines
}

#[test]
fn synthetic_seal_parser_rejects_every_malformed_shape() {
    let valid = valid_manifest_lines();
    assert!(parse_synthetic_seal(&format!("{}\n", valid.join("\n"))));

    let mut blank = valid.clone();
    blank.insert(0, String::new());
    assert!(parse_synthetic_seal(&format!("{}\n", blank.join("\n"))));

    let mut extra_space = valid.clone();
    let (hex, rest) = extra_space[0].split_once("  ").expect("separator");
    extra_space[0] = format!("{hex}   {rest}");
    assert!(!parse_synthetic_seal(&format!("{}\n", extra_space.join("\n"))));

    let mut bad_path = valid.clone();
    bad_path[0] = format!("{}  src/other.rs", "a".repeat(64));
    assert!(!parse_synthetic_seal(&format!("{}\n", bad_path.join("\n"))));

    let mut bad_case = valid.clone();
    bad_case[0] = format!("{}  contracts/holdouts/99/monolith.ts", "a".repeat(64));
    assert!(!parse_synthetic_seal(&format!("{}\n", bad_case.join("\n"))));

    let mut bad_filename = valid.clone();
    bad_filename[0] = format!("{}  contracts/holdouts/01/other.ts", "a".repeat(64));
    assert!(!parse_synthetic_seal(&format!("{}\n", bad_filename.join("\n"))));

    assert!(!parse_synthetic_seal(&format!("{}\n", valid[0])));

    let mut unordered = valid.clone();
    unordered.swap(0, 1);
    assert!(!parse_synthetic_seal(&format!("{}\n", unordered.join("\n"))));

    let eleven = valid[..valid.len() - 3].to_vec();
    assert!(!parse_synthetic_seal(&format!("{}\n", eleven.join("\n"))));

    let mut missing_kind = valid.clone();
    missing_kind[1] = format!("{}  contracts/holdouts/01/monolith.ts", "a".repeat(64));
    assert!(!parse_synthetic_seal(&format!("{}\n", missing_kind.join("\n"))));
}
