use crate::canonical::canonical_json;
use crate::error::{Error, Result};
use crate::manifest::{Action, Manifest};
use crate::tree::{digest_tree, TreeEntry};
use serde_json::{json, Value};
use std::path::Path;
use weft::hash::sha256_hex;

#[derive(Clone, Debug)]
pub struct ActionPlan {
    pub action: Action,
    pub entries: Vec<TreeEntry>,
    pub tree: String,
    pub key_fields: Value,
    pub key: String,
}

pub fn key_fields(manifest: &Manifest, action: &Action, tree: &str) -> Value {
    let mut outputs = action.outputs.clone();
    outputs.sort();
    let mut toolchain = action.toolchain.clone();
    toolchain.sort();
    let mut fields = json!({
        "action": action.name,
        "command": action.command,
        "cwd": action.cwd.as_deref().unwrap_or("."),
        "environment": &action.environment,
        "outputs": outputs,
        "purity": action.purity,
        "repository": manifest.id,
        "toolchain": toolchain,
        "tree": tree,
    });
    if !action.depends_on.is_empty() {
        let mut sorted = action.depends_on.clone();
        sorted.sort();
        fields["dependsOn"] = json!(sorted);
    }
    fields
}

pub fn action_key(fields: &Value) -> Result<String> {
    Ok(format!(
        "sha256:{}",
        sha256_hex(canonical_json(fields)?.as_bytes())
    ))
}

pub fn plan_action(manifest: &Manifest, action_name: &str, root: &Path) -> Result<ActionPlan> {
    let action = manifest
        .action(action_name)
        .cloned()
        .ok_or_else(|| Error::Invalid(format!("manifest has no action {action_name:?}")))?;
    let (entries, tree) = digest_tree(root, &action.inputs)?;
    let fields = key_fields(manifest, &action, &tree);
    let key = action_key(&fields)?;
    Ok(ActionPlan {
        action,
        entries,
        tree,
        key_fields: fields,
        key,
    })
}
