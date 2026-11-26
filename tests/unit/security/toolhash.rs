//! Full tool-definition JCS hashing and fail-closed refusal at startup and
//! before every `tools/call`.

use super::support::{assert_content_id, jcs_object, jcs_string, sha256_hex};

#[derive(Debug, Clone)]
pub struct ToolDefinition {
    pub name: String,
    pub title: String,
    pub description: String,
    pub input_schema: String,
    pub output_schema: String,
    pub read_only: bool,
    pub destructive: bool,
    pub idempotent: bool,
    pub open_world_hint: bool,
}

impl ToolDefinition {
    pub fn canonical_json(&self) -> String {
        jcs_object(&[
            ("description", jcs_string(&self.description)),
            ("destructiveHint", self.destructive.to_string()),
            ("idempotentHint", self.idempotent.to_string()),
            ("inputSchema", self.input_schema.clone()),
            ("name", jcs_string(&self.name)),
            ("openWorldHint", self.open_world_hint.to_string()),
            ("outputSchema", self.output_schema.clone()),
            ("readOnlyHint", self.read_only.to_string()),
            ("title", jcs_string(&self.title)),
        ])
    }

    pub fn content_id(&self) -> String {
        format!("sha256:{}", sha256_hex(self.canonical_json().as_bytes()))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyError {
    ManifestMismatch,
    MalformedManifest,
}

#[derive(Debug, Clone)]
pub struct ToolRouter {
    pub expected: String,
    pub verified_calls: u64,
    pub refused_calls: u64,
}

impl ToolRouter {
    pub fn startup(&mut self, live: &str) -> Result<(), VerifyError> {
        self.verify(live)
    }

    pub fn before_call(&mut self, live: &str) -> Result<(), VerifyError> {
        match self.verify(live) {
            Ok(()) => {
                self.verified_calls += 1;
                Ok(())
            }
            Err(error) => {
                self.refused_calls += 1;
                Err(error)
            }
        }
    }

    fn verify(&self, live: &str) -> Result<(), VerifyError> {
        if !live.starts_with("sha256:") || live[7..].len() != 64 {
            return Err(VerifyError::MalformedManifest);
        }
        if live != self.expected {
            return Err(VerifyError::ManifestMismatch);
        }
        Ok(())
    }
}

fn sample_tool() -> ToolDefinition {
    ToolDefinition {
        name: "status".to_string(),
        title: "Status".to_string(),
        description: "Read-only status".to_string(),
        input_schema: "{\"type\":\"object\"}".to_string(),
        output_schema: "{\"type\":\"object\"}".to_string(),
        read_only: true,
        destructive: false,
        idempotent: true,
        open_world_hint: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_definition_is_deterministic_and_content_addressed() {
        let tool = sample_tool();
        assert_eq!(tool.canonical_json(), tool.canonical_json());
        assert_content_id(&tool.content_id());
        assert!(tool.canonical_json().starts_with("{\"description\":"));
        assert!(tool.canonical_json().ends_with("\"title\":\"Status\"}"));
    }

    #[test]
    fn startup_accepts_matching_manifest() {
        let id = sample_tool().content_id();
        let mut router = ToolRouter {
            expected: id.clone(),
            verified_calls: 0,
            refused_calls: 0,
        };
        assert_eq!(router.startup(&id), Ok(()));
        assert_eq!(router.verified_calls, 0);
    }

    #[test]
    fn startup_refuses_mismatched_or_malformed_manifest() {
        let id = sample_tool().content_id();
        let mut router = ToolRouter {
            expected: id.clone(),
            verified_calls: 0,
            refused_calls: 0,
        };
        assert_eq!(
            router
                .startup("sha256:0000000000000000000000000000000000000000000000000000000000000000"),
            Err(VerifyError::ManifestMismatch)
        );
        assert_eq!(
            router.startup("not-a-content-id"),
            Err(VerifyError::MalformedManifest)
        );
    }

    #[test]
    fn verification_happens_before_every_call() {
        let id = sample_tool().content_id();
        let mut router = ToolRouter {
            expected: id.clone(),
            verified_calls: 0,
            refused_calls: 0,
        };
        for _ in 0..5 {
            assert_eq!(router.before_call(&id), Ok(()));
        }
        assert_eq!(router.verified_calls, 5);
        assert_eq!(router.refused_calls, 0);
    }

    #[test]
    fn any_definition_mutation_changes_hash_and_stops_dispatch() {
        let original = sample_tool();
        let expected = original.content_id();
        let mut router = ToolRouter {
            expected: expected.clone(),
            verified_calls: 0,
            refused_calls: 0,
        };

        let mutations = [
            (
                "name",
                ToolDefinition {
                    name: "status2".to_string(),
                    ..original.clone()
                },
            ),
            (
                "title",
                ToolDefinition {
                    title: "Other".to_string(),
                    ..original.clone()
                },
            ),
            (
                "description",
                ToolDefinition {
                    description: "Different".to_string(),
                    ..original.clone()
                },
            ),
            (
                "inputSchema",
                ToolDefinition {
                    input_schema: "{\"type\":\"array\"}".to_string(),
                    ..original.clone()
                },
            ),
            (
                "outputSchema",
                ToolDefinition {
                    output_schema: "{\"type\":\"null\"}".to_string(),
                    ..original.clone()
                },
            ),
            (
                "readOnlyHint",
                ToolDefinition {
                    read_only: false,
                    ..original.clone()
                },
            ),
            (
                "destructive",
                ToolDefinition {
                    destructive: true,
                    ..original.clone()
                },
            ),
            (
                "idempotent",
                ToolDefinition {
                    idempotent: false,
                    ..original.clone()
                },
            ),
            (
                "openWorldHint",
                ToolDefinition {
                    open_world_hint: true,
                    ..original.clone()
                },
            ),
        ];
        for (label, mutated) in &mutations {
            assert_ne!(
                mutated.content_id(),
                expected,
                "mutation not detected: {label}"
            );
            assert_eq!(
                router.before_call(&mutated.content_id()),
                Err(VerifyError::ManifestMismatch)
            );
        }
        assert_eq!(router.refused_calls, mutations.len() as u64);
        assert_eq!(router.verified_calls, 0, "no dispatch after mutation");
    }

    #[test]
    fn key_order_and_unknown_fields_change_the_hash() {
        let tool = sample_tool();
        let canonical = tool.canonical_json();
        let reordered = "{\"name\":\"status\",\"description\":\"Read-only status\"}";
        assert_ne!(canonical, reordered);
        let with_unknown = format!("{},{}\n", &canonical[..canonical.len() - 1], "\"extra\":1}");
        assert_ne!(
            sha256_hex(canonical.as_bytes()),
            sha256_hex(with_unknown.as_bytes())
        );
    }

    #[test]
    fn annotations_are_all_present_and_open_world_is_false() {
        let tool = sample_tool();
        let json = tool.canonical_json();
        for key in [
            "readOnlyHint",
            "destructiveHint",
            "idempotentHint",
            "openWorldHint",
            "title",
        ] {
            assert!(json.contains(key), "missing annotation: {key}");
        }
        assert!(json.contains("\"openWorldHint\":false"));
        assert!(!tool.open_world_hint);
    }
}
