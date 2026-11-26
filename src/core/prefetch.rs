#![forbid(unsafe_code)]

//! Explicit offline grammar prefetch. The pinned language pack is built with
//! `default-features = false`, so `get_language` resolves only statically
//! compiled grammars; this command performs no network access and is the only
//! product path that resolves grammars outside static analysis.

use serde::Serialize;

use crate::contracts::hash_chain::ContentId;
use crate::core::error::CoreError;

pub const LANGUAGES: [&str; 4] = ["javascript", "typescript", "tsx", "python"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GrammarRecord {
    pub language: &'static str,
    pub content_id: ContentId,
}

/// Resolve every pinned grammar and return a deterministic, sorted record per
/// language. Failure is fail-closed: no partial list is returned.
pub fn prefetch() -> Result<Vec<GrammarRecord>, CoreError> {
    let mut records = Vec::with_capacity(LANGUAGES.len());
    for language in LANGUAGES {
        let grammar = tree_sitter_language_pack::get_language(language).map_err(|error| {
            CoreError::ParserUnavailable(language.to_owned(), error.to_string())
        })?;
        let content_id = crate::model::jcs::content_id_of(&serde_json::json!({
            "language": language,
            "nodeKindCount": grammar.node_kind_count(),
        }))?;
        records.push(GrammarRecord {
            language,
            content_id,
        });
    }
    records.sort_by(|left, right| left.language.cmp(right.language));
    Ok(records)
}
