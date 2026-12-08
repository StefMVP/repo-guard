use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ScanMode {
    Staged,
    Tracked,
    History,
}

impl ScanMode {
    pub fn as_str(self) -> &'static str {
        match self {
            ScanMode::Staged => "staged",
            ScanMode::Tracked => "tracked",
            ScanMode::History => "history",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Profile {
    Private,
    Candidate,
}

impl Profile {
    pub fn as_str(self) -> &'static str {
        match self {
            Profile::Private => "private",
            Profile::Candidate => "candidate",
        }
    }

    pub fn is_candidate(self) -> bool {
        match self {
            Profile::Candidate => true,
            Profile::Private => false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Severity {
    Error,
    Warning,
    Info,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ApprovalKind {
    BinaryReview,
    ScannerException,
    AuthorApproval,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HookEvent {
    PreCommit,
    CommitMsg,
    PrePush,
}

impl HookEvent {
    pub const ALL: [HookEvent; 3] = [
        HookEvent::PreCommit,
        HookEvent::CommitMsg,
        HookEvent::PrePush,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            HookEvent::PreCommit => "pre-commit",
            HookEvent::CommitMsg => "commit-msg",
            HookEvent::PrePush => "pre-push",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ReviewDecision {
    Ready,
    Blocked,
}

impl ReviewDecision {
    pub fn as_str(self) -> &'static str {
        match self {
            ReviewDecision::Ready => "ready",
            ReviewDecision::Blocked => "blocked",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AuditScope {
    Local,
    Full,
}

impl AuditScope {
    pub fn as_str(self) -> &'static str {
        match self {
            AuditScope::Local => "local",
            AuditScope::Full => "full",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HistoryStatus {
    Recorded,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PluginScope {
    Global,
    Org,
    Project,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginFinding {
    pub severity: Severity,
    pub rule: String,
    pub file: String,
    #[serde(default)]
    pub line: usize,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fix_hint: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "kebab-case")]
pub enum PluginOutcome {
    Passed {
        plugin_id: String,
    },
    Findings {
        plugin_id: String,
        findings: Vec<PluginFinding>,
    },
    Failed {
        plugin_id: String,
        message: String,
    },
    Skipped {
        plugin_id: String,
        reason: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Finding {
    pub rule: String,
    pub path: String,
    pub line: usize,
    pub commit: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<Severity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fix_hint: Option<String>,
}

impl Finding {
    pub fn new(
        rule: impl Into<String>,
        path: impl Into<String>,
        line: usize,
        commit: impl Into<String>,
    ) -> Self {
        Self {
            rule: rule.into(),
            path: path.into(),
            line,
            commit: commit.into(),
            fingerprint: None,
            severity: None,
            message: None,
            fix_hint: None,
        }
    }

    pub fn with_fingerprint(mut self, fingerprint: String) -> Self {
        self.fingerprint = Some(fingerprint);
        self
    }

    pub fn with_details(
        mut self,
        severity: Severity,
        message: impl Into<String>,
        fix_hint: Option<String>,
    ) -> Self {
        self.severity = Some(severity);
        self.message = Some(message.into());
        self.fix_hint = fix_hint;
        self
    }
}

#[derive(Debug)]
pub struct GuardError(pub String);

impl GuardError {
    pub fn new(msg: impl Into<String>) -> Self {
        Self(msg.into())
    }
}

impl fmt::Display for GuardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for GuardError {}

impl From<std::io::Error> for GuardError {
    fn from(err: std::io::Error) -> Self {
        Self(err.to_string())
    }
}

impl From<serde_json::Error> for GuardError {
    fn from(err: serde_json::Error) -> Self {
        Self(err.to_string())
    }
}

impl From<toml::de::Error> for GuardError {
    fn from(err: toml::de::Error) -> Self {
        Self(err.to_string())
    }
}

pub type Result<T> = std::result::Result<T, GuardError>;
