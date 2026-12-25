use crate::core::domain::state::{AllowlistRule, Config, ProofSuiteStep};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InitPreset {
    Rust,
    Node,
    Pnpm,
    Yarn,
    Bun,
    Go,
    Python,
    PythonUv,
}

impl InitPreset {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Rust => "rust",
            Self::Node => "node",
            Self::Pnpm => "pnpm",
            Self::Yarn => "yarn",
            Self::Bun => "bun",
            Self::Go => "go",
            Self::Python => "python",
            Self::PythonUv => "python-uv",
        }
    }
}

fn node_denied_arg_patterns() -> Vec<String> {
    vec![
        "--listTests".to_owned(),
        "--listTests=true".to_owned(),
        "--passWithNoTests".to_owned(),
        "--passWithNoTests=true".to_owned(),
    ]
}

fn python_denied_arg_patterns() -> Vec<String> {
    vec!["--collect-only".to_owned(), "--co".to_owned()]
}

fn python_env_passthrough() -> Vec<String> {
    vec![
        "PIP_CACHE_DIR".to_owned(),
        "PYTHONPATH".to_owned(),
        "UV_CACHE_DIR".to_owned(),
    ]
}

fn push_python_base_allowlist(cfg: &mut Config) {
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
    cfg.allowlist.push(AllowlistRule {
        program: "mypy".to_owned(),
        allowed_arg_prefixes: vec!["src".to_owned(), "tests".to_owned(), ".".to_owned()],
        timeout_secs: Some(180),
    });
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
            cfg.denied_arg_patterns = node_denied_arg_patterns();
            cfg.proof_suites.insert(
                "default".to_owned(),
                vec![ProofSuiteStep {
                    program: "npm".to_owned(),
                    args: vec!["test".to_owned()],
                    timeout_secs: Some(300),
                }],
            );
        }
        InitPreset::Pnpm => {
            cfg.allowlist.push(AllowlistRule {
                program: "pnpm".to_owned(),
                allowed_arg_prefixes: vec!["test".to_owned(), "run".to_owned(), "exec".to_owned()],
                timeout_secs: Some(300),
            });
            cfg.proof_env.passthrough = vec![
                "NODE_ENV".to_owned(),
                "PNPM_HOME".to_owned(),
                "NVM_DIR".to_owned(),
            ];
            cfg.denied_arg_patterns = node_denied_arg_patterns();
            cfg.proof_suites.insert(
                "default".to_owned(),
                vec![ProofSuiteStep {
                    program: "pnpm".to_owned(),
                    args: vec!["test".to_owned()],
                    timeout_secs: Some(300),
                }],
            );
        }
        InitPreset::Yarn => {
            cfg.allowlist.push(AllowlistRule {
                program: "yarn".to_owned(),
                allowed_arg_prefixes: vec!["test".to_owned(), "run".to_owned()],
                timeout_secs: Some(300),
            });
            cfg.proof_env.passthrough = vec![
                "NODE_ENV".to_owned(),
                "YARN_CACHE_FOLDER".to_owned(),
                "NVM_DIR".to_owned(),
            ];
            cfg.denied_arg_patterns = node_denied_arg_patterns();
            cfg.proof_suites.insert(
                "default".to_owned(),
                vec![ProofSuiteStep {
                    program: "yarn".to_owned(),
                    args: vec!["test".to_owned()],
                    timeout_secs: Some(300),
                }],
            );
        }
        InitPreset::Bun => {
            cfg.allowlist.push(AllowlistRule {
                program: "bun".to_owned(),
                allowed_arg_prefixes: vec!["test".to_owned(), "run".to_owned()],
                timeout_secs: Some(300),
            });
            cfg.proof_env.passthrough = vec!["NODE_ENV".to_owned(), "BUN_INSTALL".to_owned()];
            cfg.denied_arg_patterns = node_denied_arg_patterns();
            cfg.proof_suites.insert(
                "default".to_owned(),
                vec![ProofSuiteStep {
                    program: "bun".to_owned(),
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
            push_python_base_allowlist(&mut cfg);
            cfg.proof_env.passthrough = python_env_passthrough();
            cfg.denied_arg_patterns = python_denied_arg_patterns();
            cfg.proof_suites.insert(
                "default".to_owned(),
                vec![ProofSuiteStep {
                    program: "pytest".to_owned(),
                    args: vec!["-q".to_owned()],
                    timeout_secs: Some(300),
                }],
            );
        }
        InitPreset::PythonUv => {
            cfg.allowlist.push(AllowlistRule {
                program: "uv".to_owned(),
                allowed_arg_prefixes: vec![
                    "run pytest".to_owned(),
                    "run ruff".to_owned(),
                    "run mypy".to_owned(),
                ],
                timeout_secs: Some(300),
            });
            push_python_base_allowlist(&mut cfg);
            cfg.proof_env.passthrough = python_env_passthrough();
            cfg.denied_arg_patterns = python_denied_arg_patterns();
            cfg.proof_suites.insert(
                "default".to_owned(),
                vec![ProofSuiteStep {
                    program: "uv".to_owned(),
                    args: vec!["run".to_owned(), "pytest".to_owned(), "-q".to_owned()],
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
    use crate::core::domain::allowlist_permits_command;

    #[test]
    fn all_init_presets_pass_config_validation() {
        for preset in [
            InitPreset::Rust,
            InitPreset::Node,
            InitPreset::Pnpm,
            InitPreset::Yarn,
            InitPreset::Bun,
            InitPreset::Go,
            InitPreset::Python,
            InitPreset::PythonUv,
        ] {
            let cfg = build_preset_config(preset);
            cfg.validate()
                .unwrap_or_else(|e| panic!("preset {} invalid: {e}", preset.as_str()));
            assert!(!cfg.allowlist.is_empty());
            assert!(cfg.proof_suites.contains_key("default"));
            assert_eq!(cfg.required_completion_suite.as_deref(), Some("default"));
        }

        let pnpm = build_preset_config(InitPreset::Pnpm);
        assert!(allowlist_permits_command(
            &pnpm.allowlist,
            "pnpm",
            &["test"]
        ));
        assert!(!allowlist_permits_command(
            &pnpm.allowlist,
            "bun",
            &["test"]
        ));

        let py = build_preset_config(InitPreset::Python);
        assert!(allowlist_permits_command(&py.allowlist, "mypy", &["src"]));

        let py_uv = build_preset_config(InitPreset::PythonUv);
        assert!(allowlist_permits_command(
            &py_uv.allowlist,
            "uv",
            &["run", "pytest", "-q"]
        ));
        assert!(allowlist_permits_command(
            &py_uv.allowlist,
            "uv",
            &["run", "mypy", "src"]
        ));
        assert!(!allowlist_permits_command(
            &py_uv.allowlist,
            "uv",
            &["run", "python", "-c", "print(1)"]
        ));
    }
}
