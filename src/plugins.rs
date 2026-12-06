use crate::process::config_dir;
use crate::types::{Finding, GuardError, PluginFinding, PluginOutcome, PluginScope, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub const PLUGIN_API_VERSION: u32 = 1;

#[derive(Debug, Clone, Deserialize)]
pub struct PluginLintSpec {
    pub cmd: Vec<String>,
    #[serde(default)]
    pub hooks: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PluginManifest {
    pub id: String,
    #[allow(dead_code)]
    #[serde(default)]
    pub version: String,
    pub api_version: u32,
    pub scope: PluginScope,
    #[serde(default)]
    pub hosts: Vec<String>,
    #[allow(dead_code)]
    #[serde(default)]
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub lint: Option<PluginLintSpec>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct RepoGuardProjectConfig {
    #[serde(default)]
    pub plugins: Option<ProjectPluginsSection>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, toml::Value>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct ProjectPluginsSection {
    #[serde(default)]
    pub paths: Vec<String>,
    #[serde(flatten)]
    pub inline: BTreeMap<String, InlinePluginSpec>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct InlinePluginSpec {
    pub cmd: Vec<String>,
    #[serde(default)]
    pub hooks: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct DiscoveredPlugin {
    pub id: String,
    pub scope: PluginScope,
    pub dir: PathBuf,
    pub cmd: Vec<String>,
    pub hooks: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PluginRequest<'a> {
    pub api_version: u32,
    pub hook: &'a str,
    pub repo_root: String,
    pub project_config: serde_json::Value,
    pub dom_snapshot: serde_json::Value,
    pub files: &'a [String],
}

#[derive(Debug, Clone, Deserialize)]
pub struct PluginResponse {
    pub plugin_id: String,
    #[serde(default)]
    pub findings: Vec<PluginFinding>,
}

pub fn load_project_config(repo: &Path) -> Result<(RepoGuardProjectConfig, serde_json::Value)> {
    let path = repo.join(".repo-guard.toml");
    if !path.is_file() {
        return Ok((
            RepoGuardProjectConfig::default(),
            serde_json::Value::Object(serde_json::Map::new()),
        ));
    }
    let text = fs::read_to_string(&path)?;
    let cfg: RepoGuardProjectConfig = toml::from_str(&text)?;
    let raw_val: toml::Value = toml::from_str(&text)?;
    let json_val = serde_json::to_value(&raw_val)?;
    Ok((cfg, json_val))
}

fn load_manifest_dir(dir: &Path, expected_scope: Option<PluginScope>) -> Result<Option<DiscoveredPlugin>> {
    let manifest_path = dir.join("plugin.toml");
    if !manifest_path.is_file() {
        return Ok(None);
    }
    let text = fs::read_to_string(&manifest_path)?;
    let manifest: PluginManifest = toml::from_str(&text).map_err(|e| {
        GuardError::new(format!(
            "Invalid plugin manifest {}: {e}",
            manifest_path.display()
        ))
    })?;
    if manifest.api_version != PLUGIN_API_VERSION {
        return Err(GuardError::new(format!(
            "Plugin '{}' declares unsupported api_version {} (expected {PLUGIN_API_VERSION}).",
            manifest.id, manifest.api_version
        )));
    }
    if !manifest.hosts.iter().any(|h| h == "repo-guard") {
        return Ok(None);
    }
    let Some(lint) = manifest.lint else {
        return Ok(None);
    };
    if lint.cmd.is_empty() {
        return Err(GuardError::new(format!(
            "Plugin '{}' has an empty [lint].cmd.",
            manifest.id
        )));
    }
    let scope = expected_scope.unwrap_or(manifest.scope);
    Ok(Some(DiscoveredPlugin {
        id: manifest.id,
        scope,
        dir: dir.to_path_buf(),
        cmd: lint.cmd,
        hooks: lint.hooks,
    }))
}

pub fn discover_plugins(repo: &Path, strict_public: bool) -> Result<(Vec<DiscoveredPlugin>, serde_json::Value)> {
    let mut plugins = Vec::new();

    // Layer 2: User-global plugins (~/.config/repo-guard/plugins/*/plugin.toml).
    // Disabled when --strict-public is set to prove OSS self-sufficiency.
    if !strict_public {
        let global_dir = config_dir().join("plugins");
        if global_dir.is_dir() {
            let mut entries: Vec<PathBuf> = fs::read_dir(&global_dir)?
                .filter_map(|e| e.ok().map(|e| e.path()))
                .filter(|p| p.is_dir())
                .collect();
            entries.sort();
            for dir in entries {
                if let Some(plugin) = load_manifest_dir(&dir, Some(PluginScope::Global))? {
                    plugins.push(plugin);
                }
            }
        }
    }

    // Layer 3/4: Project-local plugins (.repo-guard/plugins/*/plugin.toml and .repo-guard.toml [plugins])
    let local_plugins_dir = repo.join(".repo-guard/plugins");
    if local_plugins_dir.is_dir() {
        let mut entries: Vec<PathBuf> = fs::read_dir(&local_plugins_dir)?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.is_dir())
            .collect();
        entries.sort();
        for dir in entries {
            if let Some(plugin) = load_manifest_dir(&dir, Some(PluginScope::Project))? {
                plugins.push(plugin);
            }
        }
    }

    let (proj_cfg, proj_json) = load_project_config(repo)?;
    if let Some(section) = proj_cfg.plugins {
        for rel_path in section.paths {
            let p = PathBuf::from(&rel_path);
            let resolved = if p.is_absolute() { p } else { repo.join(p) };
            if let Some(plugin) = load_manifest_dir(&resolved, Some(PluginScope::Project))? {
                plugins.push(plugin);
            } else {
                return Err(GuardError::new(format!(
                    "Configured plugin path '{}' has no valid plugin.toml.",
                    resolved.display()
                )));
            }
        }
        for (name, spec) in section.inline {
            if spec.cmd.is_empty() {
                return Err(GuardError::new(format!(
                    "Inline plugin '{name}' in .repo-guard.toml has an empty cmd."
                )));
            }
            plugins.push(DiscoveredPlugin {
                id: name,
                scope: PluginScope::Project,
                dir: repo.to_path_buf(),
                cmd: spec.cmd,
                hooks: spec.hooks,
            });
        }
    }

    Ok((plugins, proj_json))
}

pub fn run_plugins(
    repo: &Path,
    hook: &str,
    files: &[String],
    strict_public: bool,
) -> Result<(Vec<PluginOutcome>, Vec<Finding>)> {
    let (plugins, project_config) = discover_plugins(repo, strict_public)?;
    let mut outcomes = Vec::new();
    let mut findings = Vec::new();

    for plugin in plugins {
        if !plugin.hooks.iter().any(|h| h == hook) {
            outcomes.push(PluginOutcome::Skipped {
                plugin_id: plugin.id,
                reason: format!("hook '{hook}' not subscribed"),
            });
            continue;
        }
        // Double-check strict_public firewall at execution boundary too.
        if strict_public && matches!(plugin.scope, PluginScope::Global) {
            outcomes.push(PluginOutcome::Skipped {
                plugin_id: plugin.id,
                reason: "disabled by --strict-public".to_string(),
            });
            continue;
        }

        let outcome = invoke_plugin(&plugin, repo, hook, files, &project_config);
        match outcome {
            PluginOutcome::Passed { ref plugin_id } => {
                let _ = plugin_id;
                outcomes.push(outcome);
            }
            PluginOutcome::Skipped {
                ref plugin_id,
                ref reason,
            } => {
                let _ = (plugin_id, reason);
                outcomes.push(outcome);
            }
            PluginOutcome::Findings {
                plugin_id: _,
                findings: ref plugin_findings,
            } => {
                for pf in plugin_findings {
                    findings.push(
                        Finding::new(&pf.rule, &pf.file, pf.line, "").with_details(
                            pf.severity,
                            &pf.message,
                            pf.fix_hint.clone(),
                        ),
                    );
                }
                outcomes.push(outcome);
            }
            PluginOutcome::Failed {
                ref plugin_id,
                ref message,
            } => {
                return Err(GuardError::new(format!(
                    "Plugin '{plugin_id}' failed: {message}"
                )));
            }
        }
    }

    Ok((outcomes, findings))
}

fn invoke_plugin(
    plugin: &DiscoveredPlugin,
    repo: &Path,
    hook: &str,
    files: &[String],
    project_config: &serde_json::Value,
) -> PluginOutcome {
    let exe_str = &plugin.cmd[0];
    let exe_path = if exe_str.starts_with('.') || exe_str.contains('/') {
        let p = PathBuf::from(exe_str);
        if p.is_absolute() {
            p
        } else {
            plugin.dir.join(p)
        }
    } else {
        PathBuf::from(exe_str)
    };

    let request = PluginRequest {
        api_version: PLUGIN_API_VERSION,
        hook,
        repo_root: repo.to_string_lossy().to_string(),
        project_config: project_config.clone(),
        dom_snapshot: serde_json::Value::Null,
        files,
    };
    let payload = match serde_json::to_vec(&request) {
        Ok(bytes) => bytes,
        Err(e) => {
            return PluginOutcome::Failed {
                plugin_id: plugin.id.clone(),
                message: format!("failed to serialize request: {e}"),
            };
        }
    };

    let mut cmd = Command::new(&exe_path);
    cmd.args(&plugin.cmd[1..])
        .current_dir(repo)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            return PluginOutcome::Failed {
                plugin_id: plugin.id.clone(),
                message: format!("failed to spawn '{}': {e}", exe_path.display()),
            };
        }
    };
    let output = match std::thread::scope(|s| -> std::io::Result<std::process::Output> {
        let writer = child.stdin.take().map(|mut stdin| {
            let bytes = &payload;
            s.spawn(move || {
                let _ = stdin.write_all(bytes);
                drop(stdin);
            })
        });
        let out = child.wait_with_output();
        if let Some(handle) = writer {
            let _ = handle.join();
        }
        out
    }) {
        Ok(o) => o,
        Err(e) => {
            return PluginOutcome::Failed {
                plugin_id: plugin.id.clone(),
                message: format!("failed waiting for plugin: {e}"),
            };
        }
    };
    let code = output.status.code().unwrap_or(-1);
    if code != 0 && code != 1 {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return PluginOutcome::Failed {
            plugin_id: plugin.id.clone(),
            message: format!("exited with code {code}: {stderr}"),
        };
    }
    let response: PluginResponse = match serde_json::from_slice(&output.stdout) {
        Ok(r) => r,
        Err(e) => {
            return PluginOutcome::Failed {
                plugin_id: plugin.id.clone(),
                message: format!("invalid JSON response: {e}"),
            };
        }
    };
    let id = if response.plugin_id.is_empty() {
        plugin.id.clone()
    } else {
        response.plugin_id
    };
    if response.findings.is_empty() && code == 0 {
        PluginOutcome::Passed { plugin_id: id }
    } else if response.findings.is_empty() && code == 1 {
        PluginOutcome::Failed {
            plugin_id: id,
            message: "exited with code 1 but returned zero findings".to_string(),
        }
    } else {
        PluginOutcome::Findings {
            plugin_id: id,
            findings: response.findings,
        }
    }
}
