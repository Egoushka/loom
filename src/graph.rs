//! Multi-action dependency graph planning.
//!
//! `dependsOn` lists action names that must complete before an action runs.
//! The graph is acyclic, validated on manifest load, and planned in a
//! deterministic dependency-first order. The aggregate graph digest binds the
//! root action and every node's action name and content key.

use crate::action::{action_key, key_fields, ActionPlan};
use crate::canonical::canonical_json;
use crate::error::{Error, Result};
use crate::manifest::{Action, Manifest};
use crate::tree::digest_tree;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeSet;
use std::path::Path;
use weft::hash::sha256_hex;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct GraphDigestNode {
    pub action: String,
    pub key: String,
}

#[derive(Clone, Debug)]
pub struct GraphPlan {
    pub root: String,
    pub nodes: Vec<ActionPlan>,
    pub digest: String,
    pub digest_nodes: Vec<GraphDigestNode>,
}

fn visit(
    manifest: &Manifest,
    name: &str,
    root: &Path,
    order: &mut Vec<ActionPlan>,
    visiting: &mut BTreeSet<String>,
    visited: &mut BTreeSet<String>,
) -> Result<()> {
    let action: &Action = manifest.action_or_err(name)?;
    if visited.contains(name) {
        return Ok(());
    }
    if !visiting.insert(name.to_string()) {
        return Err(Error::Invalid(format!(
            "action dependency graph contains a cycle at {name:?}"
        )));
    }
    let mut dependencies = action.depends_on.clone();
    dependencies.sort();
    dependencies.dedup();
    for dependency in &dependencies {
        visit(manifest, dependency, root, order, visiting, visited)?;
    }
    visiting.remove(name);
    visited.insert(name.to_string());
    let (entries, tree) = digest_tree(root, &action.inputs)?;
    let fields = key_fields(manifest, action, &tree);
    let key = action_key(&fields)?;
    order.push(ActionPlan {
        action: action.clone(),
        entries,
        tree,
        key_fields: fields,
        key,
    });
    Ok(())
}

/// Plan the action and every transitive dependency, dependencies first.
pub fn plan_graph(manifest: &Manifest, action_name: &str, root: &Path) -> Result<GraphPlan> {
    let mut nodes = Vec::new();
    let mut visiting = BTreeSet::new();
    let mut visited = BTreeSet::new();
    visit(
        manifest,
        action_name,
        root,
        &mut nodes,
        &mut visiting,
        &mut visited,
    )?;
    let digest_nodes: Vec<GraphDigestNode> = nodes
        .iter()
        .map(|node| GraphDigestNode {
            action: node.action.name.clone(),
            key: node.key.clone(),
        })
        .collect();
    let digest = graph_digest(action_name, &digest_nodes)?;
    Ok(GraphPlan {
        root: action_name.to_string(),
        nodes,
        digest,
        digest_nodes,
    })
}

/// Hash the root action and ordered node action names/keys.
pub fn graph_digest(root: &str, nodes: &[GraphDigestNode]) -> Result<String> {
    let body = json!({
        "nodes": nodes,
        "root": root,
    });
    Ok(format!(
        "sha256:{}",
        sha256_hex(canonical_json(&body)?.as_bytes())
    ))
}
