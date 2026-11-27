#![forbid(unsafe_code)]

//! DECISION-033 test-only constructors for invalid domain objects.
//!
//! Authorized seams: duplicate step IDs (distinct indices) so the transform
//! duplicate-step branch becomes reachable. The other named seams are probed
//! explicitly so their remaining unreachability can be reported with reasons.
//! No product behaviour, source file, threshold or exclusion is changed.

use crate::contracts::hash_chain::ContentId;
use crate::model::plan::{
    ChangeSet, CommandSpec, Rollback, SeamPlan, StepContract, Verification,
};

fn id(value: u8) -> ContentId {
    ContentId::new(format!("sha256:{}", format!("{value:02x}").repeat(32))).unwrap()
}

fn step(step_id: &str, index: u64) -> StepContract {
    StepContract {
        step_id: step_id.into(),
        index,
        title: "Extract a".into(),
        rationale: "visible contributions".into(),
        seam_score: 0.5,
        frozen_api: vec![],
        input_node_ids: vec![],
        change_set: ChangeSet {
            content_id: id(1),
            writes: vec![],
            deletes: vec![],
            symlinks: vec![],
            bridges: vec![],
        },
        verification: Verification {
            parity_precheck: true,
            parity_postcheck: true,
            perf_compare: true,
            commands: vec![CommandSpec {
                program: "A:/tool/decouple-anything.exe".into(),
                args: vec!["parity-check".into()],
            }],
        },
        rollback: Rollback {
            pre_state_manifest_content_id: id(2),
            byte_exact: true,
            global_promotion_lock: true,
        },
    }
}

#[test]
fn duplicate_step_ids_with_distinct_indices_reach_transform_rejection() {
    // The model validator keys uniqueness on `index`, so this object is a
    // valid SeamPlan yet carries two identical step IDs.
    let mut plan = SeamPlan {
        contract_version: "v1.0.0".into(),
        content_id: id(3),
        graph_content_id: id(4),
        previous_content_id: None,
        steps: vec![step("extract-a", 0), step("extract-a", 1)],
    };
    assert_eq!(plan.validate(), Ok(()));
    plan.content_id = plan.compute_content_id().unwrap();
    assert_eq!(plan.validate(), Ok(()));

    let error = crate::transform::build_stage_plan(&plan).expect_err("duplicate step id");
    assert_eq!(
        error,
        crate::transform::TransformError::DuplicateStep {
            step_id: "extract-a".into()
        }
    );
}

#[test]
fn duplicate_stage_ids_are_rejected_at_the_chain_type_level() {
    // A test-only HashChain with duplicate stage IDs is constructible even
    // though validate_chain's stage-derived constructor cannot emit one.
    let chain = crate::contracts::hash_chain::HashChain {
        graph: id(5),
        plan: id(5),
        lock: id(6),
        baseline: id(7),
        proof: id(8),
    };
    assert!(!chain.has_unique_stages());
    assert!(!crate::model::chain::chain_is_ordered(&chain));
}

#[test]
fn non_finite_and_exponent_number_inputs_are_probed() {
    // serde_json::Number::from_f64 returns None for NaN/Infinity; the JSON
    // serializer therefore rejects such values before JCS number formatting.
    assert!(serde_json::Number::from_f64(f64::NAN).is_none());
    assert!(serde_json::Number::from_f64(f64::INFINITY).is_none());
    let nan = serde_json::json!({"value": f64::NAN});
    assert_eq!(nan["value"], serde_json::Value::Null);

    // Rust's finite f64 Display emits a full decimal expansion, never an
    // exponent form, so the canonical_number exponent branch has no input.
    for value in [1e21_f64, 1e300, 1e-7, -1e21, f64::MAX, f64::MIN_POSITIVE] {
        assert!(!value.to_string().contains('e'), "unexpected exponent: {value:?}");
        let number = serde_json::Number::from_f64(value).expect("finite number");
        assert!(crate::model::canonical_json(&number).is_ok());
    }
}
