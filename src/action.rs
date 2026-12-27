use crate::canonical::digest;
use crate::error::{Error, Result};
use crate::manifest::{Action, Manifest};
use crate::tree::{digest_tree, TreeEntry};
use serde_json::{json, Value};
use std::path::Path;

#[derive(Clone, Debug)]
pub struct ActionPlan {
    pub action: Action,
    pub entries: Vec<TreeEntry>,
    pub tree: String,
    pub key_fields: Value,
    pub key: String,
}

impl ActionPlan {
    /// Digests the action's inputs under `root` and derives its key.
    pub(crate) fn of(manifest: &Manifest, action: &Action, root: &Path) -> Result<Self> {
        let (entries, tree) = digest_tree(root, &action.inputs)?;
        let fields = key_fields(manifest, action, &tree);
        let key = action_key(&fields)?;
        Ok(Self {
            action: action.clone(),
            entries,
            tree,
            key_fields: fields,
            key,
        })
    }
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
    digest(fields)
}

pub fn plan_action(manifest: &Manifest, action_name: &str, root: &Path) -> Result<ActionPlan> {
    let action = manifest
        .action(action_name)
        .ok_or_else(|| Error::Invalid(format!("manifest has no action {action_name:?}")))?;
    ActionPlan::of(manifest, action, root)
}
