use crate::action::{plan_action, ActionPlan};
use crate::error::{Error, Result};
use crate::graph::{graph_digest, plan_graph, GraphDigestNode, GraphPlan};
use crate::manifest::Manifest;
use crate::proof::{
    self, publish_proof, restore_cache, store_outputs, verify_record, ManifestRef, ProofBody,
    RunRef, VerifiedProof,
};
use crate::tree::{digest_tree, TreeEntry};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use weft::capability::{scope_covers, CapabilityRequest, Grant};
use weft::event::now_ms;
use weft::executor::{execute_job_with_secrets, RunReport};
use weft::sandbox::SandboxMode;
use weft::scheduler::{JobSpec, ResourceLimits};
use weft::secrets::SecretStore;
use weft::Kernel;

#[derive(Clone, Debug)]
pub struct RunOptions {
    pub sandbox: SandboxMode,
    pub timeout_ms: Option<u64>,
    pub cache: bool,
    pub grant: bool,
    pub job_id: Option<String>,
    pub limits: ResourceLimits,
}

impl Default for RunOptions {
    fn default() -> Self {
        Self {
            sandbox: SandboxMode::Auto,
            timeout_ms: None,
            cache: true,
            grant: false,
            job_id: None,
            limits: ResourceLimits::default(),
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum CacheState {
    Hit,
    Miss,
    Disabled,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct OutputSummary {
    pub tree: String,
    pub manifest: String,
    pub files: Vec<TreeEntry>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct ProofSummary {
    pub record: String,
    pub key_id: String,
    pub digest: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct RunSummary {
    pub action: String,
    pub action_key: String,
    pub manifest_digest: String,
    pub input_tree: String,
    pub cache: CacheState,
    pub ok: bool,
    pub state: String,
    #[serde(default)]
    pub job_id: Option<String>,
    #[serde(default)]
    pub attempt: Option<u32>,
    #[serde(default)]
    pub exit_code: Option<i32>,
    #[serde(default)]
    pub output: Option<String>,
    #[serde(default)]
    pub sandbox: Option<String>,
    #[serde(default)]
    pub sandbox_enforced: Option<bool>,
    #[serde(default)]
    pub sandbox_note: Option<String>,
    #[serde(default)]
    pub outputs: Option<OutputSummary>,
    #[serde(default)]
    pub proof: Option<ProofSummary>,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct GraphRunSummary {
    pub action: String,
    pub graph_digest: String,
    pub ok: bool,
    #[serde(default)]
    pub failed: Option<String>,
    pub nodes: Vec<RunSummary>,
}

pub struct Workbench {
    manifest_path: PathBuf,
    state_dir: PathBuf,
    workspace: PathBuf,
    manifest: Manifest,
    kernel: Kernel,
    secrets: SecretStore,
}

impl Workbench {
    /// Open a manifest-backed workspace with durable Weft state in `state_dir`
    /// and jobs rooted at `workspace` (defaults to the manifest directory).
    pub fn open(
        manifest_path: impl AsRef<Path>,
        state_dir: impl AsRef<Path>,
        workspace: Option<PathBuf>,
    ) -> Result<Self> {
        Self::open_with_secret_dir(manifest_path, state_dir, workspace, None)
    }

    /// Same as [`Workbench::open`], with an explicit host secret directory.
    /// `None` uses `WEFT_SECRETS_DIR` / prefixed environment secrets.
    pub fn open_with_secret_dir(
        manifest_path: impl AsRef<Path>,
        state_dir: impl AsRef<Path>,
        workspace: Option<PathBuf>,
        secret_dir: Option<PathBuf>,
    ) -> Result<Self> {
        let manifest_path = manifest_path.as_ref().to_path_buf();
        let manifest = load_manifest(&manifest_path)?;
        let parent = manifest_path
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let workspace = workspace.unwrap_or_else(|| parent.to_path_buf());
        fs::create_dir_all(&workspace)?;
        let workspace = fs::canonicalize(&workspace)?;
        let state_dir = state_dir.as_ref().to_path_buf();
        fs::create_dir_all(&state_dir)?;
        let state_dir = fs::canonicalize(&state_dir)?;
        let kernel = Kernel::open_with_workspace(&state_dir, &workspace)?;
        let secrets = match secret_dir {
            Some(dir) => SecretStore::new(Some(dir)),
            None => SecretStore::from_env(),
        };
        Ok(Self {
            manifest_path,
            state_dir,
            workspace,
            manifest,
            kernel,
            secrets,
        })
    }

    pub fn secrets(&self) -> &SecretStore {
        &self.secrets
    }

    pub fn manifest_path(&self) -> &Path {
        &self.manifest_path
    }

    /// Reload the manifest from disk so a long-lived daemon follows edits.
    pub fn reload_manifest(&mut self) -> Result<()> {
        self.manifest = load_manifest(&self.manifest_path)?;
        Ok(())
    }

    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    pub fn workspace(&self) -> &Path {
        &self.workspace
    }

    pub fn kernel(&self) -> &Kernel {
        &self.kernel
    }

    pub fn kernel_mut(&mut self) -> &mut Kernel {
        &mut self.kernel
    }

    pub fn plan(&self, action_name: &str) -> Result<ActionPlan> {
        plan_action(&self.manifest, action_name, &self.workspace)
    }

    pub fn plan_graph(&self, action_name: &str) -> Result<GraphPlan> {
        plan_graph(&self.manifest, action_name, &self.workspace)
    }

    pub fn action_has_dependencies(&self, action_name: &str) -> bool {
        self.manifest
            .action(action_name)
            .is_some_and(|action| !action.depends_on.is_empty())
    }

    pub fn requirements(&self, action_name: &str) -> Result<Vec<(String, CapabilityRequest)>> {
        self.manifest.requirements_for(action_name)
    }

    pub fn required_requests(&self, action_name: &str) -> Result<Vec<CapabilityRequest>> {
        Ok(self
            .requirements(action_name)?
            .into_iter()
            .map(|(_, request)| request)
            .collect())
    }

    /// Provision grants for every node in the action's dependency graph.
    pub fn grant_graph(&mut self, action_name: &str) -> Result<Vec<Grant>> {
        let graph = self.plan_graph(action_name)?;
        let mut created = Vec::new();
        for node in graph.nodes {
            created.extend(self.grant_action(&node.action.name)?);
        }
        Ok(created)
    }

    /// Provision grants for capability requests that have no active grant of
    /// the same kind whose scope covers the request. Existing grants are not
    /// duplicated or widened, so an exhausted budget stays exhausted.
    pub fn grant_action(&mut self, action_name: &str) -> Result<Vec<Grant>> {
        let requests = self.required_requests(action_name)?;
        let active = self.kernel.active_grants();
        let mut created = Vec::new();
        for request in requests {
            let covered = active.iter().any(|grant| {
                grant.kind == request.kind
                    && scope_covers(grant.scope.as_deref(), request.scope.as_deref())
            });
            if covered {
                continue;
            }
            created.push(
                self.kernel
                    .grant(&request.kind, request.scope.clone(), request.max)?,
            );
        }
        Ok(created)
    }

    pub fn run_action(&mut self, action_name: &str, options: RunOptions) -> Result<RunSummary> {
        let plan = self.plan(action_name)?;
        let action = plan.action.clone();
        let cache_enabled = options.cache && action.effective_cache();
        if cache_enabled {
            if let Some(cached) = restore_cache(
                &self.kernel,
                &self.state_dir,
                &self.workspace,
                &action,
                &plan.key,
            )? {
                return Ok(self.summary_from_cache(&plan, cached));
            }
        }

        if options.grant {
            self.grant_action(action_name)?;
        }
        let requests = self.required_requests(action_name)?;
        let missing = self.kernel.missing_requirements(&requests);
        if !missing.is_empty() {
            return Err(Error::MissingCapability {
                action: action.name.clone(),
                missing,
            });
        }

        let job_id = options
            .job_id
            .clone()
            .unwrap_or_else(|| self.next_job_id(&action.name));
        let timeout_ms = options.timeout_ms.or_else(|| {
            action
                .timeout_seconds
                .map(|seconds| seconds.saturating_mul(1000))
        });
        let declared = action.limits.clone().unwrap_or_default();
        let limits = ResourceLimits {
            cpu_seconds: options.limits.cpu_seconds.or(declared.cpu_seconds),
            memory_bytes: options.limits.memory_bytes.or(declared.memory_bytes),
            file_size_bytes: options.limits.file_size_bytes.or(declared.file_size_bytes),
            open_files: options.limits.open_files.or(declared.open_files),
            processes: options.limits.processes.or(declared.processes),
        };
        let spec = JobSpec {
            id: job_id.clone(),
            command: action.command.clone(),
            cwd: action.cwd.clone(),
            requires: requests,
            priority: 0,
            max_attempts: 1,
            retry_backoff_ms: 0,
            not_before_ms: None,
            inputs: action.inputs.clone(),
            environment: action.environment.clone(),
            sandbox: options.sandbox,
            timeout_ms,
            limits,
        };
        self.kernel.enqueue(spec)?;
        let report = execute_job_with_secrets(&mut self.kernel, &job_id, now_ms(), &self.secrets)?;
        let succeeded = report.state == "succeeded";

        let (output_ref, outputs) = if succeeded {
            let (entries, tree) = digest_tree(&self.workspace, &action.outputs)?;
            let stored = store_outputs(&self.kernel, &self.workspace, &entries, &tree)?;
            (
                Some(stored.clone()),
                Some(OutputSummary {
                    tree,
                    manifest: stored.manifest,
                    files: entries,
                }),
            )
        } else {
            (None, None)
        };

        let body = ProofBody {
            format: proof::PROOF_FORMAT.to_string(),
            action_key: plan.key.clone(),
            key_fields: plan.key_fields.clone(),
            manifest: ManifestRef::from_manifest(&self.manifest),
            ok: succeeded,
            exit_code: report.exit_code,
            error: report.error.clone(),
            run: Some(run_ref(&report)),
            outputs: output_ref,
            recorded_at_ms: now_ms(),
        };
        let proof = if action.effective_proof() != "none" {
            let published = publish_proof(&self.kernel, &self.state_dir, &body)?;
            Some(ProofSummary {
                record: published.record,
                key_id: published.key_id,
                digest: published.digest,
            })
        } else {
            None
        };

        Ok(RunSummary {
            action: action.name,
            action_key: plan.key,
            manifest_digest: self.manifest.digest.clone(),
            input_tree: plan.tree,
            cache: if cache_enabled {
                CacheState::Miss
            } else {
                CacheState::Disabled
            },
            ok: succeeded,
            state: report.state,
            job_id: Some(report.job_id),
            attempt: Some(report.attempt),
            exit_code: report.exit_code,
            output: report.output,
            sandbox: Some(report.sandbox),
            sandbox_enforced: Some(report.sandbox_enforced),
            sandbox_note: report.sandbox_note,
            outputs,
            proof,
            error: report.error,
        })
    }

    /// Run the action and its transitive dependencies in dependency order.
    /// Each node keeps its own cache entry and signed proof; the aggregate
    /// summary carries the graph digest. Execution stops at the first failed
    /// node.
    pub fn run_graph(&mut self, action_name: &str, options: RunOptions) -> Result<GraphRunSummary> {
        let graph = self.plan_graph(action_name)?;
        let multi = graph.nodes.len() > 1;
        let mut nodes = Vec::new();
        let mut digest_nodes = Vec::new();
        let mut failed = None;
        for plan in &graph.nodes {
            let mut node_options = options.clone();
            if multi {
                node_options.job_id = options
                    .job_id
                    .as_ref()
                    .map(|base| format!("{base}-{}", plan.action.name));
            }
            // Re-plan each node after its dependencies complete so inputs
            // generated by a dependency are part of the node's tree and key.
            let summary = self.run_action(&plan.action.name, node_options)?;
            let ok = summary.ok;
            let name = summary.action.clone();
            digest_nodes.push(GraphDigestNode {
                action: name.clone(),
                key: summary.action_key.clone(),
            });
            nodes.push(summary);
            if !ok {
                failed = Some(name);
                break;
            }
        }
        let digest = graph_digest(&graph.root, &digest_nodes)?;
        Ok(GraphRunSummary {
            action: graph.root,
            graph_digest: digest,
            ok: failed.is_none(),
            failed,
            nodes,
        })
    }

    pub fn proof_for_current_tree(
        &self,
        action_name: &str,
    ) -> Result<(ActionPlan, Option<VerifiedProof>)> {
        let plan = self.plan(action_name)?;
        let proof = proof::lookup_proof(&self.kernel, &self.state_dir, &plan.key)?;
        Ok((plan, proof))
    }

    pub fn verify_record(&self, record: &str) -> Result<VerifiedProof> {
        verify_record(&self.kernel, record)
    }

    pub fn proof_count(&self) -> Result<usize> {
        Ok(proof::load_entries(&self.state_dir)?.len())
    }

    fn summary_from_cache(&self, plan: &ActionPlan, cached: proof::CachedOutput) -> RunSummary {
        let body = cached.proof.body;
        RunSummary {
            action: plan.action.name.clone(),
            action_key: plan.key.clone(),
            manifest_digest: self.manifest.digest.clone(),
            input_tree: plan.tree.clone(),
            cache: CacheState::Hit,
            ok: true,
            state: "succeeded".to_string(),
            job_id: body.run.as_ref().map(|run| run.job_id.clone()),
            attempt: body.run.as_ref().map(|run| run.attempt),
            exit_code: body.exit_code.or(Some(0)),
            output: body.run.as_ref().and_then(|run| run.output.clone()),
            sandbox: body.run.as_ref().map(|run| run.sandbox.clone()),
            sandbox_enforced: body.run.as_ref().map(|run| run.sandbox_enforced),
            sandbox_note: body.run.as_ref().and_then(|run| run.sandbox_note.clone()),
            outputs: Some(OutputSummary {
                tree: cached.tree,
                manifest: cached.manifest,
                files: cached.files,
            }),
            proof: Some(ProofSummary {
                record: cached.proof.record,
                key_id: cached.proof.key_id,
                digest: cached.proof.digest,
            }),
            error: None,
        }
    }

    fn next_job_id(&self, action_name: &str) -> String {
        let base = format!("loom-{action_name}-{}", now_ms());
        if self.kernel.job(&base).is_none() {
            return base;
        }
        for suffix in 2u32.. {
            let candidate = format!("{base}-{suffix}");
            if self.kernel.job(&candidate).is_none() {
                return candidate;
            }
        }
        unreachable!("u32 suffix space exhausted")
    }
}

fn load_manifest(manifest_path: &Path) -> Result<Manifest> {
    Manifest::load(manifest_path).map_err(|error| match error {
        Error::Io(io) => Error::Manifest(format!(
            "cannot read manifest {}: {io}",
            manifest_path.display()
        )),
        other => other,
    })
}

fn run_ref(report: &RunReport) -> RunRef {
    RunRef {
        job_id: report.job_id.clone(),
        attempt: report.attempt,
        exit_code: report.exit_code,
        error: report.error.clone(),
        stdout: report.stdout.clone(),
        stderr: report.stderr.clone(),
        output: report.output.clone(),
        sandbox: report.sandbox.clone(),
        sandbox_enforced: report.sandbox_enforced,
        sandbox_note: report.sandbox_note.clone(),
    }
}
