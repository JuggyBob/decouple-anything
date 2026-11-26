#![forbid(unsafe_code)]

//! Small closed vocabularies shared by the canonical stage models. These are
//! model-local enums; frozen status constants live in `src/contracts`.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::model::validate::is_valid_reason_code;

macro_rules! closed_enum {
    ($name:ident, $as_str_fn:ident, $($variant:ident => $wire:literal),+ $(,)?) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
        pub enum $name {
            $(#[serde(rename = $wire)] $variant),+
        }

        impl $name {
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $wire),+
                }
            }
        }
    };
}

closed_enum!(Language, language_as_str,
    TypeScript => "typescript",
    JavaScript => "javascript",
    Python => "python",
);

closed_enum!(Split, split_as_str,
    Train => "train",
    Holdout => "holdout",
);

closed_enum!(NodeKind, node_kind_as_str,
    Module => "module",
    Function => "function",
    Class => "class",
    Variable => "variable",
    Type => "type",
    Unknown => "unknown",
);

closed_enum!(EdgeKind, edge_kind_as_str,
    Import => "import",
    Call => "call",
    SharedState => "shared-state",
    TypeOnly => "type-only",
    Reexport => "reexport",
    Unknown => "unknown",
);

closed_enum!(EffectKind, effect_kind_as_str,
    Stdout => "stdout",
    Stderr => "stderr",
    Return => "return",
    File => "file",
    NetworkDenied => "network-denied",
    ClockMasked => "clock-masked",
    RandomMasked => "random-masked",
);

closed_enum!(SurvivorClass, survivor_class_as_str,
    Unreviewed => "unreviewed",
    Equivalent => "equivalent",
    NotViable => "not_viable",
);

closed_enum!(PerfMethod, perf_method_as_str,
    PairedTostBlockBootstrap => "paired-tost-block-bootstrap",
    PairedWilcoxonSensitivity => "paired-wilcoxon-sensitivity",
);

/// Sorted, deduplicated, uppercase verdict/evidence reason-code list.
pub fn normalize_reason_codes(mut codes: Vec<String>) -> Vec<String> {
    codes.retain(|code| is_valid_reason_code(code));
    codes.sort();
    codes.dedup();
    codes
}

/// True when each reason code is uppercase-shaped, strictly increasing.
pub fn reason_codes_are_canonical(codes: &[String]) -> bool {
    codes.iter().all(|code| is_valid_reason_code(code))
        && crate::model::validate::is_sorted_unique_strings(codes)
}
