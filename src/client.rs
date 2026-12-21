//! Loom local/remote client. Local mode opens a manifest-backed workbench
//! lazily; remote mode sends the same operations over Weft's Unix-socket
//! JSON-Lines protocol.

use crate::error::{Error, Result};
use crate::ops::{self, GrantResponse, GraphView, PlanView, ProofView, RequirementView};
use crate::proof::VerifiedProof;
use crate::solve::{SolveRequest, SolveSummary};
use crate::workbench::{GraphRunSummary, RunOptions, RunSummary, Workbench};
use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

struct LocalClient {
    manifest: PathBuf,
    state_dir: PathBuf,
    workspace: PathBuf,
    secret_dir: Option<PathBuf>,
    workbench: Option<Box<Workbench>>,
}

impl LocalClient {
    fn workbench_mut(&mut self) -> Result<&mut Workbench> {
        if self.workbench.is_none() {
            let workbench = Workbench::open_with_secret_dir(
                &self.manifest,
                &self.state_dir,
                Some(self.workspace.clone()),
                self.secret_dir.clone(),
            )?;
            self.workbench = Some(Box::new(workbench));
        }
        Ok(self.workbench.as_mut().expect("workbench opened above"))
    }

    fn call(&mut self, op: &str, params: Value) -> Result<Value> {
        match op {
            "plan" | "graph" | "requires" => {
                ops::dispatch_read_only(&self.manifest, &self.workspace, op, params)
            }
            _ => ops::dispatch(self.workbench_mut()?, op, params),
        }
    }
}

pub struct Client {
    inner: ClientInner,
}

enum ClientInner {
    Local(LocalClient),
    Remote {
        socket: PathBuf,
        token: Option<String>,
    },
}

impl Client {
    pub fn local(
        manifest: impl Into<PathBuf>,
        state_dir: impl Into<PathBuf>,
        workspace: impl Into<PathBuf>,
    ) -> Self {
        Self::local_with_secret_dir(manifest, state_dir, workspace, None)
    }

    pub fn local_with_secret_dir(
        manifest: impl Into<PathBuf>,
        state_dir: impl Into<PathBuf>,
        workspace: impl Into<PathBuf>,
        secret_dir: Option<PathBuf>,
    ) -> Self {
        Client {
            inner: ClientInner::Local(LocalClient {
                manifest: manifest.into(),
                state_dir: state_dir.into(),
                workspace: workspace.into(),
                secret_dir,
                workbench: None,
            }),
        }
    }

    pub fn remote(socket: impl Into<PathBuf>) -> Self {
        Self::remote_with_token(socket, None)
    }

    pub fn remote_with_token(socket: impl Into<PathBuf>, token: Option<String>) -> Self {
        Client {
            inner: ClientInner::Remote {
                socket: socket.into(),
                token,
            },
        }
    }

    pub fn is_remote(&self) -> bool {
        matches!(self.inner, ClientInner::Remote { .. })
    }

    pub fn call(&mut self, op: &str, params: Value) -> Result<Value> {
        match &mut self.inner {
            ClientInner::Local(local) => local.call(op, params),
            ClientInner::Remote { socket, token } => remote_call(socket, token.clone(), op, params),
        }
    }

    pub fn status(&mut self) -> Result<Value> {
        self.call("status", json!({}))
    }

    pub fn plan(&mut self, action: &str) -> Result<PlanView> {
        decode(self.call("plan", json!({ "action": action }))?)
    }

    pub fn graph(&mut self, action: &str) -> Result<GraphView> {
        decode(self.call("graph", json!({ "action": action }))?)
    }

    pub fn requires(&mut self, action: &str) -> Result<Vec<RequirementView>> {
        decode(self.call("requires", json!({ "action": action }))?)
    }

    pub fn grant(&mut self, action: &str) -> Result<GrantResponse> {
        decode(self.call("grant", json!({ "action": action }))?)
    }

    fn run_params(action: &str, options: &RunOptions) -> Value {
        let mut params = json!({
            "action": action,
            "sandbox": options.sandbox.as_str(),
            "cache": options.cache,
            "grant": options.grant,
        });
        if let Some(timeout_ms) = options.timeout_ms {
            params["timeoutMs"] = json!(timeout_ms);
        }
        if let Some(job_id) = &options.job_id {
            params["jobId"] = json!(job_id);
        }
        if !options.limits.is_empty() {
            if let Ok(limits) = serde_json::to_value(&options.limits) {
                params["limits"] = limits;
            }
        }
        params
    }

    pub fn run(&mut self, action: &str, options: &RunOptions) -> Result<RunSummary> {
        decode(self.call("run", Self::run_params(action, options))?)
    }

    pub fn run_graph(&mut self, action: &str, options: &RunOptions) -> Result<GraphRunSummary> {
        decode(self.call("run", Self::run_params(action, options))?)
    }

    pub fn proof(&mut self, action: &str) -> Result<ProofView> {
        decode(self.call("proof", json!({ "action": action }))?)
    }

    pub fn verify(&mut self, record: &str) -> Result<VerifiedProof> {
        decode(self.call("verify", json!({ "record": record }))?)
    }

    pub fn solve(&mut self, request: &SolveRequest) -> Result<SolveSummary> {
        decode(self.call("solve", serde_json::to_value(request)?)?)
    }
}

fn remote_call(socket: &Path, token: Option<String>, op: &str, params: Value) -> Result<Value> {
    match weft::protocol::call_value_with_auth(socket, op, params, token.as_deref()) {
        Ok(value) => Ok(value),
        Err(weft::Error::Api { kind, message }) => Err(Error::Remote { kind, message }),
        Err(error) => Err(Error::Remote {
            kind: error.kind().to_string(),
            message: error.to_string(),
        }),
    }
}

fn decode<T: DeserializeOwned>(value: Value) -> Result<T> {
    serde_json::from_value(value).map_err(Error::Json)
}
