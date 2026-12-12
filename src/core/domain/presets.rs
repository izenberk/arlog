use crate::core::domain::state::{AllowlistRule, Config, ProofSuiteStep};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InitPreset {
    Rust,
    Node,
    Go,
    Python,
}

impl InitPreset {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Rust => "rust",
            Self::Node => "node",
            Self::Go => "go",
            Self::Python => "python",
        }
    }
}

/// Builds a validated opt-in `Config` with narrow allowlist rules and a starter
/// `default` proof suite for the requested ecosystem preset.
pub fn build_preset_config(preset: InitPreset) -> Config {
    let mut cfg = Config::default();
    match preset {
        InitPreset::Rust => {
            cfg.allowlist.push(AllowlistRule {
                program: "cargo".to_owned(),
                allowed_arg_prefixes: vec![
                    "fmt".to_owned(),
                    "clippy".to_owned(),
                    "test".to_owned(),
                    "check".to_owned(),
                ],
                timeout_secs: Some(300),
            });
            cfg.proof_env.passthrough = vec![
                "CARGO_TARGET_DIR".to_owned(),
                "RUSTUP_TOOLCHAIN".to_owned(),
                "SCCACHE_DIR".to_owned(),
            ];
            cfg.denied_arg_patterns = vec!["--no-run".to_owned(), "--list".to_owned()];
            cfg.proof_suites.insert(
                "default".to_owned(),
                vec![
                    ProofSuiteStep {
                        program: "cargo".to_owned(),
                        args: vec![
                            "fmt".to_owned(),
                            "--all".to_owned(),
                            "--".to_owned(),
                            "--check".to_owned(),
                        ],
                        timeout_secs: Some(60),
                    },
                    ProofSuiteStep {
                        program: "cargo".to_owned(),
                        args: vec![
                            "clippy".to_owned(),
                            "--all-targets".to_owned(),
                            "--all-features".to_owned(),
                            "--".to_owned(),
                            "-D".to_owned(),
                            "warnings".to_owned(),
                        ],
                        timeout_secs: Some(300),
                    },
                    ProofSuiteStep {
                        program: "cargo".to_owned(),
                        args: vec!["test".to_owned(), "--all-targets".to_owned()],
                        timeout_secs: Some(300),
                    },
                ],
            );
        }
        InitPreset::Node => {
            cfg.allowlist.push(AllowlistRule {
                program: "npm".to_owned(),
                allowed_arg_prefixes: vec!["test".to_owned(), "run".to_owned()],
                timeout_secs: Some(300),
            });
            cfg.allowlist.push(AllowlistRule {
                program: "npx".to_owned(),
                allowed_arg_prefixes: vec![
                    "tsc".to_owned(),
                    "vitest".to_owned(),
                    "jest".to_owned(),
                    "eslint".to_owned(),
                ],
                timeout_secs: Some(300),
            });
            cfg.proof_env.passthrough = vec![
                "NODE_ENV".to_owned(),
                "NPM_CONFIG_CACHE".to_owned(),
                "NVM_DIR".to_owned(),
                "PNPM_HOME".to_owned(),
            ];
            cfg.denied_arg_patterns = vec![
                "--listTests".to_owned(),
                "--listTests=true".to_owned(),
                "--passWithNoTests".to_owned(),
                "--passWithNoTests=true".to_owned(),
            ];
            cfg.proof_suites.insert(
                "default".to_owned(),
                vec![ProofSuiteStep {
                    program: "npm".to_owned(),
                    args: vec!["test".to_owned()],
                    timeout_secs: Some(300),
                }],
            );
        }
        InitPreset::Go => {
            cfg.allowlist.push(AllowlistRule {
                program: "go".to_owned(),
                allowed_arg_prefixes: vec!["test".to_owned(), "vet".to_owned(), "build".to_owned()],
                timeout_secs: Some(300),
            });
            cfg.proof_env.passthrough = vec![
                "GOCACHE".to_owned(),
                "GONOSUMDB".to_owned(),
                "GOPROXY".to_owned(),
                "GOROOT".to_owned(),
            ];
            cfg.denied_arg_patterns = vec![
                "-run=^$".to_owned(),
                "-run ^$".to_owned(),
                "--run=^$".to_owned(),
                "--run ^$".to_owned(),
                "-list=.*".to_owned(),
                "-list .*".to_owned(),
                "--list=.*".to_owned(),
                "--list .*".to_owned(),
            ];
            cfg.proof_suites.insert(
                "default".to_owned(),
                vec![
                    ProofSuiteStep {
                        program: "go".to_owned(),
                        args: vec!["vet".to_owned(), "./...".to_owned()],
                        timeout_secs: Some(120),
                    },
                    ProofSuiteStep {
                        program: "go".to_owned(),
                        args: vec!["test".to_owned(), "./...".to_owned()],
                        timeout_secs: Some(300),
                    },
                ],
            );
        }
        InitPreset::Python => {
            cfg.allowlist.push(AllowlistRule {
                program: "pytest".to_owned(),
                allowed_arg_prefixes: vec!["-q".to_owned(), "-k".to_owned(), "tests".to_owned()],
                timeout_secs: Some(300),
            });
            cfg.allowlist.push(AllowlistRule {
                program: "ruff".to_owned(),
                allowed_arg_prefixes: vec!["check".to_owned(), "format".to_owned()],
                timeout_secs: Some(120),
            });
            cfg.proof_env.passthrough = vec![
                "PIP_CACHE_DIR".to_owned(),
                "PYTHONPATH".to_owned(),
                "UV_CACHE_DIR".to_owned(),
            ];
            cfg.denied_arg_patterns = vec!["--collect-only".to_owned(), "--co".to_owned()];
            cfg.proof_suites.insert(
                "default".to_owned(),
                vec![ProofSuiteStep {
                    program: "pytest".to_owned(),
                    args: vec!["-q".to_owned()],
                    timeout_secs: Some(300),
                }],
            );
        }
    }
    cfg.required_completion_suite = Some("default".to_owned());
    cfg
}

#[cfg(test)]
mod tests {
    use super::{InitPreset, build_preset_config};

    #[test]
    fn all_init_presets_pass_config_validation() {
        for preset in [
            InitPreset::Rust,
            InitPreset::Node,
            InitPreset::Go,
            InitPreset::Python,
        ] {
            let cfg = build_preset_config(preset);
            cfg.validate()
                .unwrap_or_else(|e| panic!("preset {} invalid: {e}", preset.as_str()));
            assert!(!cfg.allowlist.is_empty());
            assert!(cfg.proof_suites.contains_key("default"));
        }
    }
}
