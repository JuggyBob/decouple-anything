#![forbid(unsafe_code)]

//! Configuration precedence and the closed, fail-closed schema.

use crate::config::load::{
    ENV_ALLOWED, ENV_FORMAT, ENV_LANGUAGES, ENV_STATE_RELATIVE, ENV_WORKTREE_RELATIVE,
    CliOverrides, parse_environment, parse_layer, reject_forbidden_keys, resolve,
};
use crate::config::schema::{
    CONTRACT_VERSION_VALUE, DEFAULT_STATE_RELATIVE, DEFAULT_WORKTREE_RELATIVE,
    LIMITS_ARTIFACT_BYTES, LIMITS_CAPTURED_BYTES, LIMITS_DECOMPRESSED_BYTES, LIMITS_EMITTED_BYTES,
    LIMITS_ENTRIES, LIMITS_ENTRY_BYTES, LIMITS_HARD_SECONDS, LIMITS_LINE_BYTES, LIMITS_MAX_SPAWNS,
    LIMITS_MODE, LIMITS_RUNNER_SECONDS, PARITY_ADVERSARIAL_CASES, PARITY_DISCLOSE_MASKS,
    PARITY_MINIMUM_KILL_RATE, PARITY_STABILIZATION_REPLAYS, PERF_ALPHA, PERF_BLOCK_PATTERN,
    PERF_HARD_UPPER_CI_RATIO, PERF_LOWER_RATIO, PERF_MAX_CV, PERF_MIN_RUNS, PERF_PREFERRED_RUNS,
    PERF_UPPER_RATIO, PERF_WARMUP_COUNT, Config, Language, OutputFormat, PartialConfig,
    compiled_defaults,
};
use crate::error::ConfigError;

const CONFIG_SCHEMA: &str = include_str!("../../../contracts/config.schema.json");

#[test]
fn frozen_constants_match_the_authoritative_config_schema() {
    let schema: serde_json::Value =
        serde_json::from_str(CONFIG_SCHEMA).expect("config schema is strict JSON");
    assert_eq!(schema["additionalProperties"], false);
    assert_eq!(schema["properties"]["contractVersion"]["const"], CONTRACT_VERSION_VALUE);

    let defs = &schema["$defs"];
    let limits = &defs["Limits"]["properties"];
    assert_eq!(limits["artifactBytes"]["const"], LIMITS_ARTIFACT_BYTES);
    assert_eq!(limits["decompressedBytes"]["const"], LIMITS_DECOMPRESSED_BYTES);
    assert_eq!(limits["entryBytes"]["const"], LIMITS_ENTRY_BYTES);
    assert_eq!(limits["entries"]["const"], LIMITS_ENTRIES);
    assert_eq!(limits["lineBytes"]["const"], LIMITS_LINE_BYTES);
    assert_eq!(limits["capturedBytes"]["const"], LIMITS_CAPTURED_BYTES);
    assert_eq!(limits["emittedBytes"]["const"], LIMITS_EMITTED_BYTES);
    assert_eq!(limits["runnerSeconds"]["const"], LIMITS_RUNNER_SECONDS);
    assert_eq!(limits["hardSeconds"]["const"], LIMITS_HARD_SECONDS);
    assert_eq!(limits["maxSpawns"]["const"], LIMITS_MAX_SPAWNS);
    assert_eq!(limits["mode"]["const"], LIMITS_MODE);

    let parity = &defs["Parity"]["properties"];
    assert_eq!(parity["stabilizationReplays"]["const"], PARITY_STABILIZATION_REPLAYS);
    assert_eq!(parity["adversarialCases"]["const"], PARITY_ADVERSARIAL_CASES);
    assert_eq!(parity["minimumKillRate"]["const"], PARITY_MINIMUM_KILL_RATE);
    assert_eq!(parity["discloseMasks"]["const"], PARITY_DISCLOSE_MASKS);

    let perf = &defs["Perf"]["properties"];
    assert_eq!(perf["runs"]["minimum"], PERF_MIN_RUNS);
    assert_eq!(perf["preferredRuns"]["const"], PERF_PREFERRED_RUNS);
    assert_eq!(perf["warmupCount"]["const"], PERF_WARMUP_COUNT);
    assert_eq!(perf["blockPattern"]["const"], PERF_BLOCK_PATTERN);
    assert_eq!(perf["alpha"]["const"], PERF_ALPHA);
    assert_eq!(perf["lowerRatio"]["const"], PERF_LOWER_RATIO);
    assert_eq!(perf["upperRatio"]["const"], PERF_UPPER_RATIO);
    assert_eq!(perf["hardUpperCiRatio"]["const"], PERF_HARD_UPPER_CI_RATIO);
    assert_eq!(perf["maxCv"]["const"], PERF_MAX_CV);

    let output = &defs["Output"]["properties"];
    assert_eq!(output["redact"]["const"], true);
    assert_eq!(output["posted"]["const"], false);

    assert_eq!(DEFAULT_WORKTREE_RELATIVE, ".decouple/worktree");
    assert_eq!(DEFAULT_STATE_RELATIVE, ".decouple/state");
}

#[test]
fn compiled_defaults_are_valid_and_form_the_floor() {
    let defaults = compiled_defaults();
    assert_eq!(defaults.validate(), Ok(()));
    assert_eq!(defaults.contract_version, "v1.0.0");
    assert_eq!(defaults.languages, vec![Language::JavaScript, Language::Python, Language::TypeScript]);
    assert_eq!(defaults.output.format, OutputFormat::Json);
    assert_eq!(defaults.project.root, ".");
    assert_eq!(defaults.project.worktree_relative, DEFAULT_WORKTREE_RELATIVE);
    assert_eq!(defaults.project.state_relative, DEFAULT_STATE_RELATIVE);
    assert!(defaults.output.redact);
    assert!(!defaults.output.posted);

    let resolved = resolve(None, None, &[], &CliOverrides::default()).expect("defaults");
    assert_eq!(resolved, defaults);
}

#[test]
fn precedence_is_flags_over_env_over_project_over_user_over_defaults() {
    let user = "languages = [\"python\"]\n[output]\nformat = \"text\"\n";
    let project = "languages = [\"javascript\"]\n[output]\nformat = \"json\"\n";
    let env = [(ENV_FORMAT.to_owned(), "text".to_owned())];
    let flags = CliOverrides {
        languages: Some(vec!["typescript".to_owned()]),
        format: Some("json".to_owned()),
        ..CliOverrides::default()
    };

    let all = resolve(Some(project), Some(user), &env, &flags).expect("resolve all");
    assert_eq!(all.languages, vec![Language::TypeScript]);
    assert_eq!(all.output.format, OutputFormat::Json);

    let env_level = resolve(Some(project), Some(user), &env, &CliOverrides::default()).unwrap();
    assert_eq!(env_level.output.format, OutputFormat::Text);
    assert_eq!(env_level.languages, vec![Language::JavaScript]);

    let project_level = resolve(Some(project), Some(user), &[], &CliOverrides::default()).unwrap();
    assert_eq!(project_level.output.format, OutputFormat::Json);
    assert_eq!(project_level.languages, vec![Language::JavaScript]);

    let user_level = resolve(None, Some(user), &[], &CliOverrides::default()).unwrap();
    assert_eq!(user_level.output.format, OutputFormat::Text);
    assert_eq!(user_level.languages, vec![Language::Python]);
}

#[test]
fn forbidden_keys_are_rejected_recursively_and_case_insensitively() {
    for text in [
        "[output]\nexecutable = 'C:\\Windows\\System32\\cmd.exe'\n",
        "[limits]\nshell = true\n",
        "[output]\nNo_Redact = true\n",
        "[perf]\nurl = 'https://example.invalid'\n",
        "[parity]\nallowShell = true\n",
        "command = 'whoami'\n",
    ] {
        assert!(
            matches!(reject_forbidden_keys(text), Err(ConfigError::ForbiddenKey { .. })),
            "must reject {text:?}"
        );
    }
    assert!(reject_forbidden_keys("[output]\nformat = \"json\"\n").is_ok());
    assert_eq!(
        crate::config::load::FORBIDDEN_KEYS.len(),
        crate::config::load::FORBIDDEN_KEYS
            .iter()
            .collect::<std::collections::BTreeSet<_>>()
            .len()
    );
    assert!(crate::config::load::FORBIDDEN_KEYS.contains(&"allow_shell"));
    assert!(crate::config::load::FORBIDDEN_KEYS.contains(&"allowShell"));
    assert!(crate::config::load::FORBIDDEN_KEYS.contains(&"noRedact"));
    assert!(crate::config::load::FORBIDDEN_KEYS.contains(&"includePii"));
    assert!(crate::config::load::FORBIDDEN_KEYS.contains(&"allowLocalDb"));
}

#[test]
fn unknown_toml_fields_are_rejected_by_deny_unknown_fields() {
    assert!(matches!(
        parse_layer("[output]\nformat = \"json\"\nunknownField = 1\n", "test"),
        Err(ConfigError::Parse { .. })
    ));
    assert!(parse_layer("[output]\nformat = \"json\"\n", "test").is_ok());

    let mut value = serde_json::to_value(compiled_defaults()).expect("serialize defaults");
    value["injected"] = serde_json::json!(true);
    assert!(serde_json::from_value::<Config>(value).is_err());
    let mut partial = serde_json::to_value(PartialConfig::default()).unwrap();
    partial["executable"] = serde_json::json!("/bin/sh");
    assert!(serde_json::from_value::<PartialConfig>(partial).is_err());
}

#[test]
fn environment_layer_only_accepts_the_frozen_allowlist() {
    assert_eq!(ENV_ALLOWED.len(), 4);
    let env = vec![
        (ENV_LANGUAGES.to_owned(), "python,typescript,python".to_owned()),
        (ENV_WORKTREE_RELATIVE.to_owned(), ".decouple/worktree".to_owned()),
        (ENV_STATE_RELATIVE.to_owned(), ".decouple/state".to_owned()),
        (ENV_FORMAT.to_owned(), "text".to_owned()),
        ("PATH".to_owned(), "/bin:/usr/bin".to_owned()),
    ];
    let partial = parse_environment(&env).expect("allowed environment");
    assert_eq!(
        partial.languages,
        Some(vec![Language::Python, Language::TypeScript])
    );
    assert_eq!(partial.output.unwrap().format, Some(OutputFormat::Text));

    for name in ["DECOUPLE_ALLOW_SHELL", "DECOUPLE_EXECUTABLE", "DECOUPLE_URL"] {
        assert!(matches!(
            parse_environment(&[(name.to_owned(), "x".to_owned())]),
            Err(ConfigError::UnknownEnvironment { .. })
        ));
    }
    assert!(matches!(
        parse_environment(&[(ENV_LANGUAGES.to_owned(), "rust".to_owned())]),
        Err(ConfigError::InvalidValue { .. })
    ));
    assert!(matches!(
        parse_environment(&[(ENV_WORKTREE_RELATIVE.to_owned(), "../escape".to_owned())]),
        Err(ConfigError::InvalidEnvironment { .. })
    ));
    assert!(matches!(
        parse_environment(&[(ENV_FORMAT.to_owned(), "yaml".to_owned())]),
        Err(ConfigError::InvalidEnvironment { .. })
    ));
}

#[test]
fn flags_cannot_select_a_program_shell_or_escaping_path() {
    let flags = CliOverrides {
        worktree_relative: Some("../escape".to_owned()),
        ..CliOverrides::default()
    };
    assert!(matches!(flags.to_partial(), Err(ConfigError::InvalidFlag { .. })));

    let flags = CliOverrides {
        state_relative: Some("C:\\secret".to_owned()),
        ..CliOverrides::default()
    };
    assert!(matches!(flags.to_partial(), Err(ConfigError::InvalidFlag { .. })));

    let flags = CliOverrides {
        format: Some("xml".to_owned()),
        ..CliOverrides::default()
    };
    assert!(matches!(flags.to_partial(), Err(ConfigError::InvalidFlag { .. })));

    let flags = CliOverrides {
        languages: Some(vec!["rust".to_owned()]),
        ..CliOverrides::default()
    };
    assert!(flags.to_partial().is_err());
}

#[test]
fn config_validation_cannot_relax_redaction_posting_or_frozen_constants() {
    let mut config = compiled_defaults();
    config.output.redact = false;
    assert!(matches!(config.validate(), Err(ConfigError::InvalidValue { field, .. }) if field == "output.redact"));

    let mut config = compiled_defaults();
    config.output.posted = true;
    assert!(config.validate().is_err());

    let mut config = compiled_defaults();
    config.contract_version = "v0.9.0".into();
    assert!(matches!(config.validate(), Err(ConfigError::InvalidValue { .. })));

    let mut config = compiled_defaults();
    config.limits.artifact_bytes += 1;
    assert!(config.validate().is_err());

    let mut config = compiled_defaults();
    config.perf.runs = 9;
    assert!(config.validate().is_err());

    let mut config = compiled_defaults();
    config.languages.clear();
    assert!(config.validate().is_err());

    let mut config = compiled_defaults();
    config.languages = vec![Language::Python, Language::JavaScript];
    assert!(config.validate().is_err());

    let text = "[output]\nredact = false\nposted = true\n";
    assert!(matches!(
        resolve(Some(text), None, &[], &CliOverrides::default()),
        Err(ConfigError::InvalidValue { .. })
    ));
}

#[test]
fn language_and_format_parsers_are_closed() {
    assert_eq!("typescript".parse::<Language>(), Ok(Language::TypeScript));
    assert_eq!("javascript".parse::<Language>(), Ok(Language::JavaScript));
    assert_eq!("python".parse::<Language>(), Ok(Language::Python));
    for bad in ["", "rust", "PYTHON", "go"] {
        assert!(bad.parse::<Language>().is_err(), "accepted {bad:?}");
    }
    assert_eq!("json".parse::<OutputFormat>(), Ok(OutputFormat::Json));
    assert_eq!("text".parse::<OutputFormat>(), Ok(OutputFormat::Text));
    assert!("yaml".parse::<OutputFormat>().is_err());
}
