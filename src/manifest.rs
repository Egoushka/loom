use crate::canonical::canonical_json;
use crate::error::{Error, Result};
use crate::tree::validate_relative_path;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use weft::capability::CapabilityRequest;
use weft::hash::sha256_hex;
use weft::scheduler::{is_valid_environment_name, EnvironmentBinding, ResourceLimits};

const BUDGET_KINDS: &[&str] = &["spend.usd", "time.seconds", "spend.charge"];

#[derive(Deserialize, Serialize, Clone, Debug, PartialEq)]
pub struct CapabilityDef {
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max: Option<f64>,
}

#[derive(Deserialize, Serialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Action {
    pub name: String,
    #[serde(default)]
    pub summary: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    pub command: Vec<String>,
    #[serde(default)]
    pub cwd: Option<String>,
    #[serde(default)]
    pub inputs: Vec<String>,
    #[serde(default)]
    pub outputs: Vec<String>,
    pub purity: String,
    #[serde(default)]
    pub cache: Option<String>,
    #[serde(default)]
    pub proof: Option<String>,
    #[serde(default)]
    pub requires: Vec<String>,
    #[serde(default)]
    pub toolchain: Vec<String>,
    #[serde(default)]
    pub environment: BTreeMap<String, EnvironmentBinding>,
    #[serde(default)]
    pub depends_on: Vec<String>,
    #[serde(default)]
    pub timeout_seconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limits: Option<ResourceLimits>,
}

impl Action {
    pub fn effective_cache(&self) -> bool {
        match self.cache.as_deref() {
            Some("content") => true,
            Some("none") => false,
            _ => matches!(self.purity.as_str(), "pure" | "read"),
        }
    }

    pub fn effective_proof(&self) -> &str {
        self.proof.as_deref().unwrap_or("none")
    }
}

#[derive(Deserialize)]
struct ManifestDoc {
    keel: String,
    id: String,
    name: String,
    version: String,
    summary: String,
    #[serde(default)]
    capabilities: BTreeMap<String, CapabilityDef>,
    #[serde(default)]
    actions: Vec<Action>,
}

#[derive(Clone, Debug)]
pub struct Manifest {
    pub raw: Value,
    pub id: String,
    pub name: String,
    pub version: String,
    pub summary: String,
    pub capabilities: BTreeMap<String, CapabilityDef>,
    pub actions: Vec<Action>,
    pub digest: String,
}

fn valid_action_name(name: &str) -> bool {
    if name.is_empty() {
        return false;
    }
    name.split('.').all(|part| {
        let mut chars = part.chars();
        matches!(chars.next(), Some('a'..='z'))
            && chars.all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '_')
    })
}

fn validate_action(
    action: &Action,
    capabilities: &BTreeMap<String, CapabilityDef>,
    seen: &mut BTreeSet<String>,
) -> Result<()> {
    if !valid_action_name(&action.name) {
        return Err(Error::Manifest(format!(
            "invalid action name {:?}",
            action.name
        )));
    }
    if !seen.insert(action.name.clone()) {
        return Err(Error::Manifest(format!("duplicate action {}", action.name)));
    }
    if action.command.is_empty() || action.command.iter().any(|arg| arg.is_empty()) {
        return Err(Error::Manifest(format!(
            "action {} has an empty command",
            action.name
        )));
    }
    if !matches!(action.purity.as_str(), "pure" | "read" | "effectful") {
        return Err(Error::Manifest(format!(
            "action {} has invalid purity {:?}",
            action.name, action.purity
        )));
    }
    if let Some(cache) = &action.cache {
        if !matches!(cache.as_str(), "content" | "none") {
            return Err(Error::Manifest(format!(
                "action {} has invalid cache mode {cache:?}",
                action.name
            )));
        }
    }
    if let Some(proof) = &action.proof {
        if !matches!(proof.as_str(), "required" | "optional" | "none") {
            return Err(Error::Manifest(format!(
                "action {} has invalid proof mode {proof:?}",
                action.name
            )));
        }
    }
    if action.timeout_seconds == Some(0) {
        return Err(Error::Manifest(format!(
            "action {} timeoutSeconds must be positive",
            action.name
        )));
    }
    if let Some(limits) = &action.limits {
        if limits.is_empty() {
            return Err(Error::Manifest(format!(
                "action {} limits must declare at least one limit",
                action.name
            )));
        }
        limits
            .validate()
            .map_err(|error| Error::Manifest(format!("action {} limits: {error}", action.name)))?;
    }
    if let Some(cwd) = &action.cwd {
        validate_relative_path(cwd)
            .map_err(|error| Error::Manifest(format!("action {} cwd: {error}", action.name)))?;
    }
    for pattern in action.inputs.iter().chain(action.outputs.iter()) {
        validate_relative_path(pattern)
            .map_err(|error| Error::Manifest(format!("action {} path: {error}", action.name)))?;
    }
    let mut requires = BTreeSet::new();
    for alias in &action.requires {
        if !capabilities.contains_key(alias) {
            return Err(Error::Manifest(format!(
                "action {} requires undefined capability {alias:?}",
                action.name
            )));
        }
        if !requires.insert(alias.clone()) {
            return Err(Error::Manifest(format!(
                "action {} lists duplicate capability {alias:?}",
                action.name
            )));
        }
    }
    for (name, binding) in &action.environment {
        if !is_valid_environment_name(name) {
            return Err(Error::Manifest(format!(
                "action {} has invalid environment variable {name:?}",
                action.name
            )));
        }
        binding.validate().map_err(|error| {
            Error::Manifest(format!(
                "action {} environment {name:?}: {error}",
                action.name
            ))
        })?;
    }
    let mut dependencies = BTreeSet::new();
    for dependency in &action.depends_on {
        if !valid_action_name(dependency) {
            return Err(Error::Manifest(format!(
                "action {} depends on invalid action name {dependency:?}",
                action.name
            )));
        }
        if dependency == &action.name {
            return Err(Error::Manifest(format!(
                "action {} may not depend on itself",
                action.name
            )));
        }
        if !dependencies.insert(dependency.as_str()) {
            return Err(Error::Manifest(format!(
                "action {} lists duplicate dependency {dependency:?}",
                action.name
            )));
        }
    }
    Ok(())
}

fn validate_dependency_graph(actions: &[Action]) -> Result<()> {
    let names: BTreeSet<&str> = actions.iter().map(|action| action.name.as_str()).collect();
    for action in actions {
        for dependency in &action.depends_on {
            if !names.contains(dependency.as_str()) {
                return Err(Error::Manifest(format!(
                    "action {} depends on undefined action {dependency:?}",
                    action.name
                )));
            }
        }
    }
    fn visit<'a>(
        name: &'a str,
        actions: &'a [Action],
        visiting: &mut BTreeSet<&'a str>,
        done: &mut BTreeSet<&'a str>,
    ) -> Result<()> {
        if done.contains(name) {
            return Ok(());
        }
        if !visiting.insert(name) {
            return Err(Error::Manifest(
                "action dependency graph contains a cycle".into(),
            ));
        }
        if let Some(action) = actions.iter().find(|action| action.name == name) {
            for dependency in &action.depends_on {
                visit(dependency, actions, visiting, done)?;
            }
        }
        visiting.remove(name);
        done.insert(name);
        Ok(())
    }
    let mut visiting = BTreeSet::new();
    let mut done = BTreeSet::new();
    for action in actions {
        visit(&action.name, actions, &mut visiting, &mut done)?;
    }
    Ok(())
}

impl Manifest {
    pub fn load(path: &Path) -> Result<Self> {
        let text = fs::read_to_string(path)
            .map_err(|error| Error::Manifest(format!("cannot read {}: {error}", path.display())))?;
        Self::parse(&text)
    }

    pub fn parse(text: &str) -> Result<Self> {
        let raw: Value = serde_json::from_str(text)?;
        let mut doc: ManifestDoc = serde_json::from_value(raw.clone())
            .map_err(|error| Error::Manifest(error.to_string()))?;
        if doc.keel != "v1" {
            return Err(Error::Manifest(format!(
                "unsupported keel version {:?}",
                doc.keel
            )));
        }
        if doc.id.is_empty() || doc.id.contains('#') || !doc.id.contains(':') {
            return Err(Error::Manifest("id must be an absolute URI".into()));
        }
        if doc.name.is_empty() || doc.version.is_empty() || doc.summary.is_empty() {
            return Err(Error::Manifest(
                "name, version, and summary must be non-empty".into(),
            ));
        }
        if doc.summary.chars().count() > 240 {
            return Err(Error::Manifest(
                "summary must be at most 240 characters".into(),
            ));
        }
        for (alias, capability) in &doc.capabilities {
            if alias.is_empty() || capability.kind.trim().is_empty() {
                return Err(Error::Manifest(
                    "capability alias and kind must be non-empty".into(),
                ));
            }
            if let Some(scope) = &capability.scope {
                if scope.trim().is_empty() {
                    return Err(Error::Manifest(format!(
                        "capability {alias} scope is empty"
                    )));
                }
            }
            if let Some(max) = capability.max {
                if !max.is_finite() || max <= 0.0 {
                    return Err(Error::Manifest(format!(
                        "capability {alias} max must be positive"
                    )));
                }
            }
            if BUDGET_KINDS.contains(&capability.kind.as_str()) && capability.max.is_none() {
                return Err(Error::Manifest(format!(
                    "budget capability {alias} requires max"
                )));
            }
        }
        let mut seen = BTreeSet::new();
        for action in &doc.actions {
            validate_action(action, &doc.capabilities, &mut seen)?;
        }
        validate_dependency_graph(&doc.actions)?;
        let digest = manifest_digest(&raw)?;
        doc.actions.shrink_to_fit();
        Ok(Self {
            raw,
            id: doc.id,
            name: doc.name,
            version: doc.version,
            summary: doc.summary,
            capabilities: doc.capabilities,
            actions: doc.actions,
            digest,
        })
    }

    pub fn action(&self, name: &str) -> Option<&Action> {
        self.actions.iter().find(|action| action.name == name)
    }
}

impl Manifest {
    pub fn action_or_err(&self, name: &str) -> Result<&Action> {
        self.action(name)
            .ok_or_else(|| Error::MissingAction(name.to_string()))
    }

    pub fn requirements_for(&self, action_name: &str) -> Result<Vec<(String, CapabilityRequest)>> {
        let action = self.action_or_err(action_name)?;
        let mut requests = Vec::new();
        for alias in &action.requires {
            let capability = self.capabilities.get(alias).ok_or_else(|| {
                Error::Manifest(format!(
                    "action {} requires undefined capability {alias:?}",
                    action.name
                ))
            })?;
            requests.push((
                alias.clone(),
                CapabilityRequest {
                    kind: capability.kind.clone(),
                    scope: capability.scope.clone(),
                    max: capability.max,
                },
            ));
        }
        Ok(requests)
    }
}

pub fn manifest_digest(raw: &Value) -> Result<String> {
    let mut body = raw
        .as_object()
        .cloned()
        .ok_or_else(|| Error::Manifest("manifest must be a JSON object".into()))?;
    body.remove("provenance");
    let canonical = canonical_json(&Value::Object(body))?;
    Ok(format!("sha256:{}", sha256_hex(canonical.as_bytes())))
}
