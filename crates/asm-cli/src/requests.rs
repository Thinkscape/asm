//! `asm list`, `get`, `update`, `add`: listing secrets and the request/approval flow.

use crate::api::Api;
use crate::error::{CliError, RERUN_TO_PICK_UP};
use crate::files::{FileBinding, SecretsDir};
use crate::state::{self, HostState};
use asm_proto::error::ErrorCode;
use asm_proto::generators::{
    GCLOUD_TOKEN_NAME, GITHUB_TOKEN_ALIAS, GITHUB_TOKEN_NAME, GcloudAccessGrant, GcloudAccessRequest,
    GcloudClaimBinding, GcloudPermission, GcloudScopeRequest, GenerationGrant, GenerationRequest,
    GenerationSelection, GithubPermission, GithubScopeRequest, SourceKind,
};
use asm_proto::names::{canonical_generated_output, generated_output};
use asm_proto::rules::LoginTarget;
use asm_proto::wire::{
    BrowserLoginMode, BrowserLoginRequest, CAPABILITY_ADD_DESTINATION_V1, CAPABILITY_BROWSER_LOGIN_V2,
    CAPABILITY_GCLOUD_ACCESS_V1, CAPABILITY_GCLOUD_ACCESS_V2, CAPABILITY_GITHUB_EXPLICIT_SCOPE_V1, GetResult,
    LeaseInfo, LeaseMode, LeaseStatus, LeasesResponse, LoginScope, MAX_POLL_WAIT_SECS, RequestBody, RequestResult,
    RequestState, RequestStatus, RequestedMode, SecretEntry, SecretsResponse, WriteResult,
};
use serde::Serialize;
use std::collections::{BTreeMap, HashSet};
use std::io::Write;
use std::path::PathBuf;
use std::time::{Duration, Instant};

/// A paired session: host state, API client, and (when usable) the secrets directory
/// after the expiry cleanup every command except `pair` performs.
pub struct Session {
    pub host: HostState,
    pub api: Api,
    pub secrets: Result<SecretsDir, CliError>,
}

impl Session {
    /// Load `host.json` and delete the files of leases past expiry.
    pub fn open() -> Result<Self, CliError> {
        let host = state::require()?;
        let api = Api::for_host(&host)?;
        let secrets = SecretsDir::open_default().and_then(|d| d.remove_expired().map(|()| d));
        Ok(Session { host, api, secrets })
    }

    /// The secrets directory, or its error (fatal for `get`).
    pub fn secrets_dir(&self) -> Result<&SecretsDir, CliError> {
        self.secrets.as_ref().map_err(Clone::clone)
    }

    /// Print a secrets-directory problem as a warning (commands that do not need it).
    pub fn warn_secrets(&self) {
        if let Err(e) = &self.secrets {
            eprintln!("warning: secrets directory: {}", e.message);
        }
    }

    /// `GET /leases`; delete the files of leases no longer reported active, then make
    /// sure a background reaper removes the remaining ones when they end.
    pub fn sync_leases(&self) -> Result<LeasesResponse, CliError> {
        let result = self.api.get("/leases").and_then(|leases: LeasesResponse| {
            if let Ok(dir) = &self.secrets {
                let active: HashSet<String> = leases
                    .leases
                    .iter()
                    .filter(|l| l.status == LeaseStatus::Active)
                    .map(|l| l.lease_id.clone())
                    .collect();
                dir.reconcile(&active)?;
            }
            Ok(leases)
        });
        if let Ok(dir) = &self.secrets {
            crate::reaper::ensure_running(dir);
        }
        result
    }
}

/// `asm list --json`: the manager's catalog plus, when it offers a Google Cloud
/// connection, the claims this CLI can request with `--project`.
#[derive(Serialize)]
struct JsonList<'a> {
    #[serde(flatten)]
    catalog: &'a SecretsResponse,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    gcloud_claims: Vec<JsonGcloudClaim>,
}

#[derive(Serialize)]
struct JsonGcloudClaim {
    claim: &'static str,
    role: &'static str,
    /// Where the role is bound: `project`, `project_or_bucket` or `bucket` (requires `--bucket`).
    binding: GcloudClaimBinding,
    oauth_scope: &'static str,
    description: &'static str,
}

fn gcloud_claims() -> Vec<JsonGcloudClaim> {
    GcloudPermission::ALL.into_iter().map(|p| JsonGcloudClaim {
        claim: p.claim(), role: p.role(), binding: p.binding(), oauth_scope: p.scope(), description: p.description(),
    }).collect()
}

pub fn list(json: bool) -> Result<(), CliError> {
    let s = Session::open()?;
    s.warn_secrets();
    s.sync_leases()?;
    let catalog: SecretsResponse = s.api.get("/secrets")?;
    let mut out = std::io::stdout().lock();
    if json {
        // Project through the public schema instead of echoing legacy status fields.
        let google = catalog.secrets.iter().any(|secret| generated_output(secret) == Some(GCLOUD_TOKEN_NAME));
        let list = JsonList { catalog: &catalog, gcloud_claims: if google { gcloud_claims() } else { Vec::new() } };
        let _ = serde_json::to_writer(&mut out, &list);
        let _ = out.write_all(b"\n");
    } else {
        let mut printed = HashSet::new();
        for secret in &catalog.secrets {
            for name in std::iter::once(&secret.name).chain(secret.aliases.iter()) {
                if printed.insert(name) {
                    let _ = writeln!(out, "{name}");
                }
            }
        }
    }
    Ok(())
}

/// The Google claim vocabulary for `asm get --help` and `asm exec --help`.
pub(crate) fn gcloud_claims_help() -> String {
    let mut text = String::from("Google Cloud claims (--project ID --permissions CLAIM[,CLAIM...]):\n");
    for p in GcloudPermission::ALL {
        let binding = match p.binding() {
            GcloudClaimBinding::Project => "project",
            GcloudClaimBinding::ProjectOrBucket => "project or --bucket",
            GcloudClaimBinding::Bucket => "--bucket only",
        };
        text.push_str(&format!("  {:<24}{:<31}{:<21}{}\n", p.claim(), p.role(), binding, p.description()));
    }
    text.push_str(concat!(
        "With --bucket NAME, the storage claims' roles are granted on that bucket in the project only.\n",
        "Other Google Cloud access is not available through ASM.",
    ));
    text
}

/// Parse `--hosts a,b` values (already split on commas) into normalised patterns.
pub(crate) fn parse_hosts(hosts: &[String]) -> Result<Vec<String>, CliError> {
    let raw: Vec<&str> = hosts
        .iter()
        .map(|h| h.trim())
        .filter(|h| !h.is_empty())
        .collect();
    Ok(asm_proto::rules::normalize_host_patterns(&raw)?)
}

fn check_name(name: &str) -> Result<(), CliError> {
    if name.trim().is_empty() {
        return Err(CliError::invalid("secret name is empty"));
    }
    asm_proto::rules::validate_agent_text("secret name", name)?;
    Ok(())
}

/// Waited past the manager's expiry before giving up on an unreachable manager.
const EXPIRY_MARGIN: Duration = Duration::from_secs(15);
/// Wait when the manager does not say when a request expires (older managers).
const FALLBACK_WAIT: Duration = Duration::from_secs(600);
/// Longest pause between retries while the manager is unreachable.
const MAX_BACKOFF: Duration = Duration::from_secs(30);

pub fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// How long, from now, the manager keeps a pending request (plus a margin): from its
/// `expires_at`, bounded by its lifetime (`0` = not sent). A request that is pending
/// cannot already be past its expiry nor outlive its lifetime; such a value means the two
/// clocks differ, and the lifetime is used instead. Neither sent → 600 s.
pub fn pending_window(expires_at: Option<&str>, lifetime_secs: u64, now: i64) -> Duration {
    let left = expires_at
        .and_then(asm_proto::time::parse_unix)
        .map(|e| e - now)
        .filter(|l| *l > 0)
        .map(|l| l as u64);
    let secs = match (left, lifetime_secs) {
        (Some(l), 0) => l,
        (Some(l), max) if l <= max => l,
        (_, 0) => return FALLBACK_WAIT,
        (_, max) => max,
    };
    Duration::from_secs(secs) + EXPIRY_MARGIN
}

/// `"10 minutes"`, `"1 minute"`, `"90 seconds"`.
fn fmt_lifetime(secs: u64) -> String {
    match secs {
        60 => "1 minute".to_owned(),
        s if s % 60 == 0 => format!("{} minutes", s / 60),
        s => format!("{s} seconds"),
    }
}

/// Retry pacing while the manager is unreachable: 1 s, doubling, at most 30 s.
pub struct Backoff(Duration);

impl Backoff {
    pub fn new() -> Self {
        Backoff(Duration::from_secs(1))
    }

    pub fn reset(&mut self) {
        self.0 = Duration::from_secs(1);
    }

    /// Sleep before the next attempt, never past `until`; `false` once `until` has passed.
    pub fn wait(&mut self, until: Instant) -> bool {
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return false;
        }
        std::thread::sleep(self.0.min(left));
        self.0 = (self.0 * 2).min(MAX_BACKOFF);
        true
    }
}

/// Submit without filesystem side effects. One deadline covers POST, polling and backoff.
pub(crate) fn submit(
    api: &Api,
    body: &RequestBody,
    deadline: Option<Instant>,
) -> Result<(RequestResult, bool), CliError> {
    submit_with(api, body, deadline, true)
}

/// [`submit`]; with `poll == false` a request the manager leaves pending fails with
/// [`CliError::pending`] at once instead of being polled (callers that must not wait).
pub(crate) fn submit_with(
    api: &Api,
    body: &RequestBody,
    deadline: Option<Instant>,
    poll: bool,
) -> Result<(RequestResult, bool), CliError> {
    let started = Instant::now();
    let mut state: RequestState = api.post_until("/requests", body, deadline)?;
    if !asm_proto::crypto::is_uuid(&state.request_id) {
        return Err(CliError::failure("the manager sent an invalid request id"));
    }
    let browser_kind = matches!(body, RequestBody::BrowserLogin(_)).then(|| body.kind());
    if browser_kind.is_some_and(|kind| state.kind != kind) {
        return Err(CliError::failure("the manager returned a different browser request kind"));
    }
    let was_pending = state.status == RequestStatus::Pending;
    if was_pending && !poll {
        return Err(CliError::pending());
    }
    let lifetime = state.pending_lifetime_secs;
    let expected = started
        + pending_window(
            state.expires_at.as_deref(),
            state.pending_lifetime_secs,
            unix_now(),
        );
    let hard = deadline;
    let retry_until = hard.map_or(expected, |h| h.min(expected));
    let mut backoff = Backoff::new();
    // The last connection error, while the manager is unreachable.
    let mut last_error: Option<String> = None;
    while state.status == RequestStatus::Pending {
        let now = Instant::now();
        let secs = match hard {
            Some(h) if now >= h => {
                return Err(match last_error {
                    Some(msg) => CliError::lost_contact(&msg, RERUN_TO_PICK_UP),
                    None => CliError::pending(),
                });
            }
            Some(h) => {
                (h.duration_since(now).as_secs_f64().ceil() as u64).clamp(1, MAX_POLL_WAIT_SECS)
            }
            None => MAX_POLL_WAIT_SECS,
        };
        let polled = Instant::now();
        match api.get_until::<RequestState>(&format!("/requests/{}?wait={secs}", state.request_id), hard) {
            Ok(s) => {
                if s.request_id != state.request_id {
                    return Err(CliError::failure("the manager returned a decision for a different request"));
                }
                if browser_kind.is_some_and(|kind| s.kind != kind) {
                    return Err(CliError::failure("the manager returned a different browser request kind"));
                }
                state = s;
                backoff.reset();
                last_error = None;
                if state.status == RequestStatus::Pending {
                    let until = hard.unwrap_or(expected);
                    std::thread::sleep(Duration::from_secs(1).saturating_sub(polled.elapsed()).min(until.saturating_duration_since(Instant::now())));
                }
            }
            Err(e) if e.exit == asm_proto::error::EXIT_PENDING => return Err(CliError::pending()),
            Err(e) if e.code == Some(ErrorCode::NotFound) => return Err(CliError::request_lost()),
            Err(e) if e.transient => {
                if !backoff.wait(retry_until) {
                    return Err(CliError::lost_contact(&e.message, RERUN_TO_PICK_UP));
                }
                last_error = Some(e.message);
            }
            Err(e) => return Err(e),
        }
    }
    match state.status {
        RequestStatus::Approved => state.result.map(|result| (result, was_pending)).ok_or_else(|| {
            CliError::failure("the manager approved the request but sent no result")
        }),
        RequestStatus::Denied => Err(CliError::denied(state.deny_reason.as_deref())),
        RequestStatus::Expired => {
            let lifetime = match state.pending_lifetime_secs {
                0 => lifetime,
                l => l,
            };
            Err(CliError::ended(match lifetime {
                0 => "expired: the request was not answered in time".to_owned(),
                l => format!("expired: no decision within {}", fmt_lifetime(l)),
            }))
        }
        RequestStatus::Cancelled => Err(CliError::ended("cancelled: the request was cancelled")),
        RequestStatus::Pending => unreachable!("loop exits only on a terminal status"),
    }
}

pub(crate) fn submit_get(
    api: &Api, body: &RequestBody, deadline: Option<Instant>, pinned: Option<&LeaseInfo>,
    capabilities: crate::bindings::GetCapabilities,
) -> Result<GetResult, CliError> {
    submit_get_with(api, body, deadline, true, pinned, capabilities)
}

/// [`submit_get`]; `poll` as in [`submit_with`].
pub(crate) fn submit_get_with(
    api: &Api, body: &RequestBody, deadline: Option<Instant>, poll: bool, pinned: Option<&LeaseInfo>,
    capabilities: crate::bindings::GetCapabilities,
) -> Result<GetResult, CliError> {
    let (result, was_pending) = submit_with(api, body, deadline, poll)?;
    let result = match result {
        RequestResult::Get(result) => result,
        RequestResult::Write(_) => return Err(CliError::failure("the manager sent a write result for a get")),
        RequestResult::Ssh(_) => return Err(CliError::failure("the manager sent an SSH result for a get")),
    };
    let RequestBody::Get { fields, generation, sentinel, lease_id, .. } = body else {
        return Err(CliError::failure("invalid get request"));
    };
    // Older managers can approve a sentinel even when the request asks for raw.
    if lease_id.is_none() && generation.is_some() && result.mode != LeaseMode::Raw {
        return Err(CliError::failure("the manager returned sentinel delivery for a new generated credential; ask for raw approval or upgrade the manager"));
    }
    let actual: HashSet<&str> = result.files.iter().map(|f| f.field.as_str()).collect();
    if !asm_proto::crypto::is_uuid(&result.lease_id)
        || result.files.is_empty()
        || actual.len() != result.files.len()
        || fields.as_ref().is_some_and(|wanted| wanted.len() != actual.len() || wanted.iter().any(|f| !actual.contains(f.as_str())))
        || lease_id.as_ref().is_some_and(|id| id != &result.lease_id)
        || lease_id.is_some() != pinned.is_some()
        || pinned.is_some_and(|lease| result.mode != lease.mode
            || result.hosts != lease.hosts || result.expires_at != lease.expires_at
            || (fields.is_none() && (actual.len() != lease.fields.len()
                || lease.fields.iter().any(|field| !actual.contains(field.as_str())))))
        || (*sentinel && result.mode != LeaseMode::Sentinel)
        || (result.mode == LeaseMode::Raw && result.files.iter().any(|f| f.substituted == Some(true)))
        || (result.generation.is_some() && match result.mode {
            LeaseMode::Raw => !result.hosts.is_empty(),
            LeaseMode::Sentinel => result.files.iter().any(|f| f.substituted == Some(false)),
        })
    {
        return Err(CliError::failure("the manager sent an inconsistent get result"));
    }
    if result.expires_at.as_deref().is_some_and(|expiry| asm_proto::time::parse_unix(expiry).is_none_or(|t| t <= unix_now())) {
        return Err(CliError::failure("the manager sent an invalid or ended lease"));
    }
    if result.validate().is_err() || (result.generation.is_some()
        && result.credential_expires_at.as_deref().and_then(asm_proto::time::parse_unix).is_none_or(|t| t <= unix_now()))
    {
        return Err(CliError::failure("the manager sent invalid generated credential metadata"));
    }
    if result.broader_lease_reuse {
        if was_pending || !capabilities.broader_lease_reuse || !body.supports_broader_lease_reuse() {
            return Err(CliError::failure("the manager returned broader lease reuse outside a negotiated automatic reuse request"));
        }
        match (generation, &result.generation) {
            (Some(request), Some(selection)) if selection.grant.covers_lease_reuse_request(request)? => return Ok(result),
            _ => return Err(CliError::failure("the reused lease does not cover the requested grant")),
        }
    }
    if let Some(pinned) = pinned {
        if result.generation.is_none() || result.generation != pinned.generation {
            return Err(CliError::failure("the manager changed the pinned generated credential grant"));
        }
        if result.operator_selected_grant {
            return Err(CliError::failure("the manager returned a fresh approval for a pinned lease"));
        }
        return Ok(result);
    }
    // Older managers could return a same-project operator selection directly.
    // With negotiated reuse, a direct response is not evidence of fresh review.
    let operator_selected = (was_pending || !capabilities.broader_lease_reuse) && result.operator_selected_grant
        && capabilities.operator_selected_grant && body.supports_operator_selected_grant();
    // Immediate results may reuse a lease, even when no lease ID was pinned.
    let operator_selected_project = was_pending && result.operator_selected_grant
        && capabilities.operator_selected_project && body.supports_operator_selected_project();
    match (generation, result.generation.as_ref().map(|selection| &selection.grant)) {
        (Some(request), Some(grant)) if grant.matches_request_exactly(request)?
            || (operator_selected && grant.can_select_for(request))
            || (operator_selected_project && grant.can_switch_project_for(request, operator_selected)) => {}
        // Legacy bound Google approvals already allowed edited OAuth scopes
        // before this capability existed. A capable manager must mark edits.
        (Some(GenerationRequest::Gcloud(_)), Some(GenerationGrant::Gcloud(_)))
            if !capabilities.operator_selected_grant && !capabilities.broader_lease_reuse => {}
        (Some(GenerationRequest::GcloudAccess(_)), _) => {
            return Err(CliError::failure("the manager did not approve the exact Google Cloud project and permissions or return a negotiated operator selection"));
        }
        (Some(request), Some(grant)) if grant.can_select_for(request) => {
            return Err(CliError::failure("the manager did not approve the exact requested grant or return a negotiated operator selection"));
        }
        (None, None) => {}
        _ => return Err(CliError::failure("the manager sent a result for a different credential source")),
    }
    Ok(result)
}

/// Managed renewal repeats the exact claims from the previously validated
/// lease, so callers need only its ID and never reconstruct authority.
pub(crate) fn replay_managed_claims(pinned: Option<&GenerationSelection>) -> Option<GenerationRequest> {
    match pinned.map(|selection| &selection.grant) {
        Some(GenerationGrant::GcloudAccess(GcloudAccessGrant::Issued { access, .. })) =>
            Some(GenerationRequest::GcloudAccess(access.clone())),
        _ => None,
    }
}

pub(crate) fn deadline(wait: Option<u64>) -> Option<Instant> {
    wait.map(|seconds| Instant::now() + Duration::from_secs(seconds))
}

/// Keep at least one second between polls when the manager answers a long poll early.
pub fn pace(started: Instant) {
    if let Some(rest) = Duration::from_secs(1).checked_sub(started.elapsed()) {
        std::thread::sleep(rest);
    }
}

#[derive(Serialize)]
struct JsonFile<'a> {
    field: &'a str,
    relative_path: &'a str,
    path: &'a PathBuf,
    delivery: crate::delivery::Delivery,
}

#[derive(Serialize)]
struct JsonGet<'a> {
    lease_id: &'a str,
    mode: LeaseMode,
    hosts: &'a [String],
    expires_at: &'a Option<String>,
    generation: &'a Option<asm_proto::generators::GenerationSelection>,
    generator_name: &'a Option<String>,
    credential_expires_at: &'a Option<String>,
    credential_version: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    login: Option<&'a LoginScope>,
    files: Vec<JsonFile<'a>>,
}

#[derive(clap::Args)]
pub(crate) struct GenerationArgs {
    /// Explicit GitHub owner/repo names; repeat or separate with commas.
    #[arg(long, value_name = "OWNER/REPO", value_delimiter = ',')]
    repositories: Vec<String>,
    /// Google Cloud project ID; conflicts with --repositories and --gcloud-scope.
    /// A compatible manager can let the operator select a different project on fresh approval.
    #[arg(long, value_name = "ID", requires = "permissions", conflicts_with_all = ["repositories", "gcloud_scopes"])]
    project: Option<String>,
    /// Cloud Storage bucket in --project (NAME or gs://NAME) that receives the storage claims'
    /// roles instead of the whole project. Required by storage=write.
    #[arg(long, value_name = "NAME", requires = "project")]
    bucket: Option<String>,
    /// GitHub KEY=LEVEL with --repositories, or Google claims (e.g. storage=read) with --project.
    /// Repeat or separate with commas. GitHub defaults to metadata=read; Google claims are required
    /// and listed below. A compatible manager can let the operator approve a different set of claims.
    #[arg(long, value_name = "CLAIM", value_delimiter = ',')]
    permissions: Vec<String>,
}

pub(crate) fn github_repositories_required() -> CliError {
    CliError::invalid("generated GitHub credentials require --repositories OWNER/REPO")
}

pub(crate) fn gcloud_access_required() -> CliError {
    CliError::invalid("generated Google Cloud credentials require --project ID --permissions CLAIM (or --gcloud-scope URI for a legacy bound generator)")
}

pub(crate) struct GenerationSelectors {
    pub github: Option<GenerationRequest>,
    pub google: Option<GenerationRequest>,
}

impl GenerationSelectors {
    pub(crate) fn capability(&self) -> Option<&'static str> {
        match &self.google {
            Some(GenerationRequest::GcloudAccess(access)) if access.needs_access_v2() => Some(CAPABILITY_GCLOUD_ACCESS_V2),
            Some(GenerationRequest::GcloudAccess(_)) => Some(CAPABILITY_GCLOUD_ACCESS_V1),
            _ if self.github.is_some() => Some(CAPABILITY_GITHUB_EXPLICIT_SCOPE_V1),
            _ => None,
        }
    }
}

impl GenerationArgs {
    pub(crate) fn into_selectors(self, gcloud_scopes: Vec<String>) -> Result<GenerationSelectors, CliError> {
        if let Some(project_id) = self.project {
            let mut permissions = Vec::with_capacity(self.permissions.len());
            for claim in &self.permissions {
                let permission = GcloudPermission::from_claim(claim)
                    .ok_or_else(|| CliError::invalid(GcloudPermission::unknown_claim_message(claim)))?;
                permissions.push(permission);
            }
            // Accept the gs:// form tools print; the name itself is validated with the claims.
            let bucket = self.bucket.map(|bucket| {
                bucket.strip_prefix("gs://").map_or(bucket.as_str(), |name| name.trim_end_matches('/')).to_owned()
            });
            let mut access = GcloudAccessRequest { project_id, permissions, bucket };
            access.canonicalize()?;
            return Ok(GenerationSelectors { github: None, google: Some(GenerationRequest::GcloudAccess(access)) });
        }
        let google = if gcloud_scopes.is_empty() {
            None
        } else {
            let mut request = GenerationRequest::Gcloud(GcloudScopeRequest { scopes: Some(gcloud_scopes) });
            request.canonicalize()?;
            Some(request)
        };
        let github = self.github_request()?;
        Ok(GenerationSelectors { github, google })
    }

    fn github_request(self) -> Result<Option<GenerationRequest>, CliError> {
        if self.repositories.is_empty() {
            return if self.permissions.is_empty() { Ok(None) } else { Err(github_repositories_required()) };
        }
        let mut permissions = BTreeMap::new();
        for item in self.permissions {
            let invalid = || CliError::invalid("permissions must be KEY=read|write|admin");
            let (key, level) = item.trim().split_once('=').ok_or_else(invalid)?;
            let level = match level {
                "read" => GithubPermission::Read,
                "write" => GithubPermission::Write,
                "admin" => GithubPermission::Admin,
                _ => return Err(invalid()),
            };
            if permissions.insert(key.to_owned(), level).is_some() {
                return Err(CliError::invalid("duplicate permission key"));
            }
        }
        let mut request = GenerationRequest::GithubApp(GithubScopeRequest {
            repositories: Some(self.repositories),
            permissions: Some(permissions),
        });
        request.canonicalize()?;
        Ok(Some(request))
    }
}

#[derive(clap::Args)]
pub struct GetArgs {
    /// Ask for raw values (for static secrets, the operator may choose sentinel delivery instead).
    #[arg(long, conflicts_with = "sentinel")]
    pub raw: bool,
    /// Require sentinel delivery for static secrets or an exact existing sentinel lease.
    #[arg(long, conflicts_with = "raw")]
    pub sentinel: bool,
    /// Proxy destination restrictions (not supported for new generated credentials).
    #[arg(long, value_delimiter = ',')]
    pub hosts: Vec<String>,
    /// Overall operator/acquisition wait, in seconds.
    #[arg(long)]
    pub wait: Option<u64>,
    #[arg(long)]
    pub json: bool,
    #[arg(long)]
    pub no_reaper: bool,
    #[command(flatten)]
    generation_args: GenerationArgs,
    /// Explicit OAuth scope URI for a legacy bound Google generator; repeat or separate with commas.
    #[arg(long = "gcloud-scope", value_name = "URI", value_delimiter = ',', conflicts_with_all = ["repositories", "permissions"])]
    pub gcloud_scopes: Vec<String>,
    /// Renew exactly this host-owned generated lease, without rebinding.
    #[arg(long, conflicts_with = "new_lease")]
    pub lease: Option<String>,
    /// Replace a generated token; may disrupt existing consumers.
    #[arg(long, conflicts_with = "new_lease")]
    pub refresh: bool,
    /// Ask for a new generated authorization instead of reusing one.
    #[arg(long, conflicts_with_all = ["lease", "refresh"])]
    pub new_lease: bool,
    /// Request a single-use login grant for this exact HTTPS password POST URL.
    /// Requires --reason TEXT. The operator chooses the vault login.
    #[arg(long, value_name = "URL", conflicts_with_all = [
        "raw", "sentinel", "hosts", "lease", "refresh", "new_lease",
        "repositories", "project", "permissions", "gcloud_scopes",
    ])]
    pub login_url: Option<String>,
    /// Requested username or email for --login-url; the operator chooses the login.
    #[arg(long, value_name = "USERNAME_OR_EMAIL", requires = "login_url")]
    pub account: Option<String>,
    /// Saved HTTPS origin used to rank logins for --login-url; does not change the POST scope.
    #[arg(long, value_name = "HTTPS_ORIGIN", requires = "login_url")]
    pub site: Option<String>,
    /// Why you need access (instead of the REASON argument); at most 250 characters.
    #[arg(long = "reason", value_name = "TEXT", conflicts_with = "reason")]
    pub reason_flag: Option<String>,
    /// [DEST=]SOURCE[::FIELD].
    #[arg(required_unless_present = "login_url")]
    pub name: Option<String>,
    /// Why you need access, shown to the operator; at most 250 characters.
    #[arg(required_unless_present_any = ["login_url", "reason_flag"])]
    pub reason: Option<String>,
}

pub fn get(mut a: GetArgs) -> Result<(), CliError> {
    if let Some(url) = a.login_url.take() {
        return get_login(a, url);
    }
    let (Some(name), Some(reason)) = (a.name.clone(), a.reason.clone().or(a.reason_flag.clone())) else {
        return Err(CliError::invalid("asm get needs NAME and REASON"));
    };
    let reason = asm_proto::rules::validate_reason(&reason)?;
    let hosts = parse_hosts(&a.hosts)?;
    let mode = RequestedMode::from_flags(a.raw, a.sentinel)?;
    let selectors = a.generation_args.into_selectors(a.gcloud_scopes)?;
    let mut capability = selectors.capability();
    let generation = selectors.github.or(selectors.google);
    let generated_flags = generation.is_some() || a.lease.is_some() || a.refresh || a.new_lease;
    let s = Session::open()?;
    let dir = s.secrets_dir()?;
    crate::bindings::require_capabilities(&s.api, generated_flags, a.sentinel || a.lease.is_some(), capability)?;
    let owned = s.sync_leases()?;
    let mut refresh_from_version = None;
    let mut pinned = None;
    // A bare name that is ambiguous now but may still reach this host's lease on it.
    let mut ambiguity: Option<(String, Vec<SecretEntry>)> = None;
    let (binding, request_name, output, fields) = if let Some(id) = &a.lease {
        if !asm_proto::crypto::is_uuid(id) {
            return Err(CliError::invalid("invalid lease id"));
        }
        let binding = asm_proto::bindings::parse_binding(&name)?;
        let lease = owned.leases.iter().find(|l| &l.lease_id == id)
            .ok_or_else(|| CliError::from(asm_proto::error::ApiError::new(ErrorCode::NotFound, "lease not found")))?;
        let selection = lease.generation.as_ref()
            .ok_or_else(|| CliError::invalid("--lease requires a generated lease"))?;
        if selection.validate().is_err() || !selection.grant.is_issued() {
            return Err(CliError::failure("the manager sent invalid generated credential metadata"));
        }
        pinned = Some(lease);
        let managed = matches!(&selection.grant, GenerationGrant::GcloudAccess(_));
        if managed {
            capability = Some(CAPABILITY_GCLOUD_ACCESS_V1);
        }
        if let Some(request) = &generation {
            if !selection.grant.matches_request_exactly(request)? {
                let message = if managed || matches!(request, GenerationRequest::GcloudAccess(_)) {
                    "the pinned Google Cloud lease does not match the exact requested project and permissions"
                } else {
                    "the pinned generated lease does not match the exact requested grant"
                };
                return Err(CliError::invalid(message));
            }
        }
        if lease.status != LeaseStatus::Active || lease.expires_at.as_deref()
            .is_some_and(|t| asm_proto::time::parse_unix(t).is_none_or(|t| t <= unix_now()))
        {
            return Err(CliError::denied(Some("lease ended; request a new lease without --lease")));
        }
        if (a.raw && lease.mode != LeaseMode::Raw) || (a.sentinel && lease.mode != LeaseMode::Sentinel) {
            return Err(CliError::invalid("delivery mode conflicts with the selected lease"));
        }
        let field = binding.field.clone().or_else(|| (binding.destination.is_some() && lease.fields.len() == 1).then(|| lease.fields[0].clone()));
        if binding.destination.is_some() && field.is_none() {
            return Err(CliError::invalid(format!("select a field; available fields: {}", lease.fields.join(", "))));
        }
        if field.as_ref().is_some_and(|f| !lease.fields.contains(f)) {
            return Err(CliError::invalid("the selected field is not authorized by this lease"));
        }
        refresh_from_version = a.refresh.then_some(lease.credential_version)
            .flatten().filter(|v| *v > 0);
        if a.refresh && refresh_from_version.is_none() {
            return Err(CliError::failure("the manager sent invalid generated credential metadata"));
        }
        let name = binding.source.clone();
        (binding, name, Some(selection.grant.output_name()), field.map(|f| vec![f]))
    } else {
        let entries = crate::bindings::catalog(&s.api)?;
        let binding = asm_proto::bindings::parse_get_binding(&name, &entries)?;
        let resolved = crate::bindings::resolve(binding.clone(), &entries);
        match resolved {
            Ok(resolved) => {
                let fields = binding.field.clone().or_else(|| binding.destination.as_ref().map(|_| resolved.available_fields[0].clone())).map(|f| vec![f]);
                (binding, resolved.request_name, resolved.generated_output, fields)
            }
            // Whole-item static gets retain the manager's historical leased-name
            // fallback, but a generated spelling (including a hidden colliding
            // alias) must not go through it.
            Err(e) if matches!(e.code, Some(ErrorCode::NotFound | ErrorCode::Ambiguous))
                && binding.destination.is_none() && binding.field.is_none()
                && !generated_flags
                && !canonical_generated_output(&binding.source).is_some_and(|output| {
                    entries.iter().any(|entry| generated_output(entry) == Some(output))
                }) => {
                if e.code == Some(ErrorCode::Ambiguous) {
                    ambiguity = Some((e.message, entries));
                }
                let name = binding.source.clone();
                (binding, name, None, None)
            }
            Err(e) => return Err(e),
        }
    };
    check_name(&request_name)?;
    let generated = output.is_some();
    if generated_flags && !generated {
        return Err(CliError::invalid("generation options require a generated secret"));
    }
    let mode = match pinned {
        Some(lease) => match lease.mode {
            LeaseMode::Raw => RequestedMode::Raw,
            LeaseMode::Sentinel => RequestedMode::Sentinel,
        },
        None if generated => mode.for_new_generated(&hosts)?,
        None => mode,
    };
    if let Some(request) = &generation {
        if output != Some(request.output_name()) {
            let message = match request {
                GenerationRequest::GithubApp(_) => "--repositories and --permissions require a generated GitHub secret",
                GenerationRequest::GcloudAccess(_) => "--project and --permissions require a generated Google Cloud secret",
                GenerationRequest::Gcloud(_) => "--gcloud-scope requires a legacy bound Google Cloud secret",
            };
            return Err(CliError::invalid(message));
        }
    } else if pinned.is_none() {
        match output {
            Some(GITHUB_TOKEN_NAME) => return Err(github_repositories_required()),
            Some(GCLOUD_TOKEN_NAME) => return Err(gcloud_access_required()),
            _ => {}
        }
    }
    let capabilities = crate::bindings::require_capabilities(
        &s.api,
        generated,
        fields.is_some() || a.sentinel || (generated && binding.source.ends_with(GITHUB_TOKEN_ALIAS)),
        capability,
    )?;
    let generation = generation.or_else(|| replay_managed_claims(pinned.and_then(|lease| lease.generation.as_ref())));
    let client_capabilities = capabilities.client_capabilities(generation.as_ref(), pinned.is_some(), a.new_lease);
    let mut body = RequestBody::Get {
        name: request_name,
        raw: mode == RequestedMode::Raw,
        sentinel: mode == RequestedMode::Sentinel,
        fields,
        generation,
        refresh: a.refresh,
        refresh_from_version,
        new_lease: a.new_lease,
        lease_id: a.lease.clone(),
        client_capabilities,
        hosts,
        reason: reason.clone(),
        agent: crate::hostinfo::agent_label(),
        login: None,
    };
    body.canonicalize()?;
    let result = submit_get(&s.api, &body, deadline(a.wait), pinned, capabilities)
        .map_err(|e| if e.message == CliError::acquisition_elapsed().message { CliError::pending() } else { e })?;
    let views = result.files.iter().map(|f| FileBinding {
        field: f.field.clone(),
        requested_path: binding.destination.clone().unwrap_or_else(|| if generated { binding.source.clone() } else { f.relative_path.clone() }),
    }).collect::<Vec<_>>();
    let stored = if generated || binding.destination.is_some() { dir.store_bindings(&result, &views)? } else { dir.store(&result)? };
    crate::reaper::ensure_running(dir);
    for file in &stored {
        file.delivery.report(&file.relative_path);
    }
    if stored.iter().any(|file| file.delivery != crate::delivery::Delivery::Raw) {
        crate::delivery::proxy_hint();
    }
    print_get(a.json, &result, &stored);
    if let Some((message, entries)) = &ambiguity {
        let leased = entries.iter()
            .find(|e| e.lease.as_ref().is_some_and(|l| l.lease_id == result.lease_id))
            .map(|e| e.aliases.first().unwrap_or(&e.name).as_str());
        eprintln!("{}", ambiguity_warning(&name, message, leased));
    }
    if let Some(selection) = &result.generation {
        let mode = if result.mode == LeaseMode::Sentinel { " --sentinel" } else { "" };
        eprintln!("refresh: asm get --lease {} --refresh{} {} {}", result.lease_id, mode, crate::bindings::shell_quote(&name), crate::bindings::shell_quote(&reason));
        if a.refresh {
            match &selection.grant {
                GenerationGrant::GithubApp(_) => eprintln!("warning: explicit refresh can invalidate tokens used by running consumers"),
                GenerationGrant::Gcloud(_) | GenerationGrant::GcloudAccess(_) =>
                    eprintln!("warning: previously released Google tokens may remain usable until credential expiry"),
            }
        }
    }
    Ok(())
}

/// Print a stored get result: JSON (`--json`) or the text block.
fn print_get(json: bool, result: &GetResult, stored: &[crate::files::StoredFile]) {
    let mut out = std::io::stdout().lock();
    if json {
        let j = JsonGet {
            lease_id: &result.lease_id,
            mode: result.mode,
            hosts: &result.hosts,
            expires_at: &result.expires_at,
            generation: &result.generation,
            generator_name: &result.generator_name,
            credential_expires_at: &result.credential_expires_at,
            credential_version: result.credential_version,
            login: result.login.as_ref(),
            files: stored
                .iter()
                .map(|f| JsonFile {
                    field: &f.field,
                    relative_path: &f.relative_path,
                    path: &f.path,
                    delivery: f.delivery,
                })
                .collect(),
        };
        let _ = writeln!(
            out,
            "{}",
            serde_json::to_string_pretty(&j).expect("serializes")
        );
    } else {
        let _ = write!(
            out,
            "{}",
            get_block(
                result,
                &stored.iter().map(|f| f.path.clone()).collect::<Vec<_>>()
            )
        );
    }
}

/// `asm get --login-url URL --reason TEXT`: a single-use login grant for one
/// HTTPS password POST endpoint, routed through asm by this machine's proxy router.
fn get_login(a: GetArgs, url: String) -> Result<(), CliError> {
    if a.name.is_some() || a.reason.is_some() {
        return Err(crate::login::no_positional_item());
    }
    let reason = a.reason_flag.ok_or_else(|| CliError::invalid("--login-url needs a reason: --reason TEXT"))?;
    let reason = asm_proto::rules::validate_reason(&reason)?;
    let target = asm_proto::rules::parse_login_url(&url)?;
    let mut body = RequestBody::BrowserLogin(BrowserLoginRequest {
        mode: BrowserLoginMode::Grant,
        url,
        site: a.site,
        account: a.account,
        reason,
        extra_fill_origins: Vec::new(),
        agent: crate::hostinfo::agent_label(),
        client_capabilities: vec![CAPABILITY_BROWSER_LOGIN_V2.to_owned()],
    });
    body.canonicalize()?;
    let s = Session::open()?;
    let dir = s.secrets_dir()?;
    if crate::router::status()?.is_none() {
        return Err(CliError::failure(
            "no asm proxy-router on this machine; the browser must run on this machine: asm browser install <target>",
        ));
    }
    for line in crate::browser::unready_installs() {
        eprintln!("warning: {line}; a browser set up this way sends the sentinel straight to the site, where it fails");
    }
    // Routing check: a browser on this machine must have sent the sign-in host through the
    // router recently (loading the login page does), or the sentinel would go straight to
    // the site and the approval would be wasted.
    let authority = crate::proxy::authority(&target.host, target.port);
    match crate::router::seen(&target.host, target.port)? {
        crate::router::Seen::Recently => {}
        crate::router::Seen::NotRecently => {
            return Err(CliError::failure(format!(
                "no browser on this machine has sent {authority} through the asm proxy router in the last {} minutes. \
                 Open the login page in the browser you will sign in with (for a JavaScript sign-in, also submit once \
                 with a made-up address), then run this again. If it keeps failing, that browser is not set up: \
                 asm browser status",
                crate::router::SEEN_SECS / 60
            )));
        }
        crate::router::Seen::Unsupported => eprintln!(
            "warning: the running asm proxy-router is older than this CLI and can't confirm the browser is routed; \
             restart it (asm doctor shows how)"
        ),
        crate::router::Seen::NoRouter => {
            return Err(CliError::failure(
                "no asm proxy-router on this machine; the browser must run on this machine: asm browser install <target>",
            ));
        }
    }
    crate::login::require_v2(&s.api)?;
    s.sync_leases()?;
    let result = crate::login::submit_browser(&s.api, &body, a.wait)?;
    let RequestBody::BrowserLogin(request) = &body else { unreachable!("constructed above") };
    let until = check_login_grant(&result, &request.url, &target.host)?;
    let routed = route_barrier(&s, &target, until);
    let stored = dir.store(&result)?;
    crate::reaper::ensure_running(dir);
    for file in &stored {
        file.delivery.report(&file.relative_path);
    }
    print_get(a.json, &result, &stored);
    routed?;
    eprintln!("open or reload the login page now, type the username and the sentinel, submit once");
    if result.files.iter().any(|f| f.field == "totp") {
        eprintln!("for a one-time code run: asm totp {}", result.lease_id);
    }
    Ok(())
}

/// Fetch only the OTP for the exact existing grant; no approval or router setup.
pub(crate) fn totp(mut lease_id: String, json: bool) -> Result<(), CliError> {
    if !asm_proto::crypto::is_uuid(&lease_id) {
        return Err(CliError::invalid("asm totp needs the lease ID returned by asm get --login-url"));
    }
    lease_id.make_ascii_lowercase();
    let s = Session::open()?;
    let dir = s.secrets_dir()?;
    crate::login::require_v2(&s.api)?;
    let owned = s.sync_leases()?;
    let lease = owned.leases.iter().find(|l| l.lease_id == lease_id).ok_or_else(|| {
        CliError::from(asm_proto::error::ApiError::new(
            ErrorCode::NotFound,
            "login grant not found; request one with asm get --login-url URL --reason TEXT",
        ))
    })?;
    let scope = lease.login.as_ref().filter(|_| {
        lease.source_kind == SourceKind::Vault && lease.mode == LeaseMode::Sentinel && lease.generation.is_none()
    })
        .ok_or_else(|| CliError::invalid("asm totp requires a browser login grant from asm get --login-url"))?;
    let target = asm_proto::rules::parse_login_url(&scope.url)
        .map_err(|_| CliError::failure("the manager listed an invalid login grant scope"))?;
    if target.canonical_url() != scope.url || lease.hosts != [target.host.as_str()] {
        return Err(CliError::failure("the manager listed an invalid login grant scope"));
    }
    if lease.status != LeaseStatus::Active || live_expiry(lease.expires_at.as_deref()).is_none() {
        return Err(CliError::denied(Some(
            "login grant ended; request a new one with asm get --login-url URL --reason TEXT",
        )));
    }
    if !lease.fields.iter().any(|field| field == "totp") {
        return Err(CliError::invalid("this browser login grant does not include a one-time code"));
    }

    let result: GetResult = s.api.post(&format!("/login-grants/{lease_id}/totp"), &())?;
    let wrong = || CliError::failure("the manager returned a different login grant or invalid one-time code");
    let [file] = result.files.as_slice() else {
        return Err(wrong());
    };
    if result.lease_id != lease_id
        || result.mode != LeaseMode::Sentinel
        || result.hosts != lease.hosts
        || result.login.as_ref() != Some(scope)
        || result.expires_at != lease.expires_at
        || live_expiry(result.expires_at.as_deref()).is_none()
        || result.generation.is_some()
        || result.validate().is_err()
        || !is_totp(file)
    {
        return Err(wrong());
    }
    // A static subset delivery updates only the returned field and preserves
    // every other file and cleanup reservation for this grant.
    let stored = dir.store(&result)?;
    crate::reaper::ensure_running(dir);
    for file in &stored {
        file.delivery.report(&file.relative_path);
    }
    print_get(json, &result, &stored);
    Ok(())
}

fn is_totp(file: &asm_proto::wire::ResultFile) -> bool {
    file.field == "totp"
        && file.substituted == Some(false)
        && (6..=10).contains(&file.content.len())
        && file.content.bytes().all(|b| b.is_ascii_digit())
}

fn live_expiry(expires_at: Option<&str>) -> Option<i64> {
    expires_at.and_then(asm_proto::time::parse_unix).filter(|&expiry| expiry > unix_now())
}

/// The approved grant must be exactly the one requested: this form action, sentinel
/// delivery for its host only, an expiry, a substituted password and at most a plain
/// username and one-time code. Returns the expiry (unix time).
fn check_login_grant(r: &GetResult, url: &str, host: &str) -> Result<i64, CliError> {
    let wrong = || CliError::failure("the manager returned a different login grant than requested");
    if !asm_proto::crypto::is_uuid(&r.lease_id)
        || r.login.as_ref().map(|l| l.url.as_str()) != Some(url)
        || r.mode != LeaseMode::Sentinel
        || r.hosts != [host]
        || r.generation.is_some()
        || r.validate().is_err()
    {
        return Err(wrong());
    }
    let until = live_expiry(r.expires_at.as_deref()).ok_or_else(wrong)?;
    let (mut password, mut username, mut totp) = (false, false, false);
    for f in &r.files {
        match (f.field.as_str(), f.substituted) {
            ("password", Some(true)) if !password && asm_proto::rules::is_sentinel(&f.content) => password = true,
            ("username", Some(false)) if !username => username = true,
            ("totp", Some(false)) if !totp && is_totp(f) => totp = true,
            _ => return Err(wrong()),
        }
    }
    if !password {
        return Err(wrong());
    }
    Ok(until)
}

/// Interval and limit of the route barrier's CONNECT probes.
const ROUTE_PROBE_EVERY: Duration = Duration::from_millis(500);
const ROUTE_PROBE_FOR: Duration = Duration::from_secs(10);

/// Wait until the manager's proxy accepts a marked CONNECT for the grant's host and
/// port (its config now carries the route), then hand the route to the local router.
fn route_barrier(s: &Session, target: &LoginTarget, until: i64) -> Result<(), CliError> {
    let r = crate::proxy::resolve_for(&s.api)?;
    let (hint, port) = r.recommended()?;
    let auth = r.proxy_auth().then(|| crate::proxy::proxy_authorization(&s.host));
    let connect_to = crate::proxy::authority(&target.host, target.port);
    let deadline = Instant::now() + ROUTE_PROBE_FOR;
    loop {
        let started = Instant::now();
        if probe_route(hint, port, &connect_to, auth.as_deref()) == Some(200) {
            break;
        }
        if Instant::now() >= deadline {
            return Err(CliError::failure("the proxy did not activate the route; run asm doctor"));
        }
        std::thread::sleep(ROUTE_PROBE_EVERY.saturating_sub(started.elapsed()));
    }
    crate::router::push_route(&target.host, target.port, until, &crate::proxy::authority(hint, port))?;
    Ok(())
}

/// Send one marked CONNECT for `target` to the proxy at `hint:port`; the answer's
/// status code, `None` when there is none.
fn probe_route(hint: &str, port: u16, target: &str, auth: Option<&str>) -> Option<u16> {
    use std::io::{BufRead, BufReader, Read};
    use std::net::ToSocketAddrs;
    let timeout = Duration::from_secs(2);
    let mut stream = (hint, port)
        .to_socket_addrs()
        .ok()?
        .find_map(|a| std::net::TcpStream::connect_timeout(&a, timeout).ok())?;
    stream.set_read_timeout(Some(timeout)).ok()?;
    stream.set_write_timeout(Some(timeout)).ok()?;
    let mut req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nAsm-Browser-Route: 1\r\n");
    if let Some(auth) = auth {
        req.push_str(&format!("Proxy-Authorization: {auth}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).ok()?;
    let mut line = String::new();
    BufReader::new(stream.take(1024)).read_line(&mut line).ok()?;
    let mut parts = line.split_whitespace();
    parts.next().filter(|v| v.starts_with("HTTP/1."))?;
    parts.next()?.parse().ok()
}

/// The text block `asm get` prints.
fn get_block(r: &GetResult, paths: &[PathBuf]) -> String {
    let mode = match r.mode {
        LeaseMode::Sentinel => "sentinel",
        LeaseMode::Raw => "raw",
    };
    let hosts = match r.mode {
        LeaseMode::Raw => "none (raw value)".to_owned(),
        LeaseMode::Sentinel => r.hosts.join(","),
    };
    let expires = r.expires_at.as_deref().unwrap_or("never");
    let mut s = format!("mode: {mode}\nhosts: {hosts}\nexpires: {expires}\n");
    if let Some(login) = &r.login {
        s.push_str(&format!("lease: {}\n", r.lease_id));
        s.push_str(&format!("login: {} (single use; routed through asm until {expires})\n", login.url));
    }
    if let Some(generation) = &r.generation {
        s.push_str(&format!("lease: {}\ngenerator: {}\ngrant: {}\ncredential expires: {}\ncredential version: {}\n",
            r.lease_id,
            r.generator_name.as_deref().unwrap_or(&generation.generator_id),
            serde_json::to_string(&generation.grant).expect("grant serializes"),
            r.credential_expires_at.as_deref().unwrap_or("unknown"),
            r.credential_version.unwrap_or(0)));
    }
    for p in paths {
        s.push_str(&p.to_string_lossy());
        s.push('\n');
    }
    s
}

fn write_result(r: RequestResult) -> Result<WriteResult, CliError> {
    match r {
        RequestResult::Write(w) => Ok(w),
        RequestResult::Get(_) => Err(CliError::failure(
            "the manager sent a get result for a write",
        )),
        RequestResult::Ssh(_) => Err(CliError::failure(
            "the manager sent an SSH result for a write",
        )),
    }
}

fn read_value() -> Result<String, CliError> {
    Ok(asm_proto::rules::read_secret_value(
        std::io::stdin().lock(),
    )?)
}

pub fn update(field: Option<String>, wait: Option<u64>, name: String) -> Result<(), CliError> {
    check_name(&name)?;
    let field = field.map(|f| f.trim().to_owned()).filter(|f| !f.is_empty());
    let value = read_value()?;
    let s = Session::open()?;
    s.warn_secrets();
    s.sync_leases()?;
    // The manager still updates this host's leased item under a name that became
    // ambiguous; say so. Best effort: the catalog only feeds the warning.
    let ambiguity = crate::bindings::catalog(&s.api).ok()
        .and_then(|entries| asm_proto::names::resolve_catalog_name(&name, &entries).err())
        .filter(|e| e.code == ErrorCode::Ambiguous)
        .map(|e| e.message);
    let body = RequestBody::Update {
        name: name.clone(),
        field,
        value,
        agent: crate::hostinfo::agent_label(),
    };
    let (result, _) = submit(&s.api, &body, deadline(wait))?;
    let w = write_result(result)?;
    // Raw leases on this secret were revoked by the update: remove their files.
    if let Err(e) = s.sync_leases() {
        eprintln!("warning: {}", e.message);
    }
    println!("updated {} in {}", w.name, w.vault);
    if let Some(message) = ambiguity {
        eprintln!("{}", ambiguity_warning(&name, &message, Some(&w.name)));
    }
    Ok(())
}

/// `name` matched several secrets, and the manager answered it with the one this host
/// holds a lease on (`leased`, when known).
fn ambiguity_warning(name: &str, message: &str, leased: Option<&str>) -> String {
    let choices = message.split_once("use one of: ").map_or(message, |(_, choices)| choices);
    let target = leased.map_or_else(|| "this host's existing lease".to_owned(), |leased| format!("this host's lease on {leased}"));
    format!("warning: {name} is ambiguous now ({choices}); asm used {target}. Request one of these names to choose.")
}

pub fn add(wait: Option<u64>, vault: Option<String>, collection: Option<String>, name: String) -> Result<(), CliError> {
    check_name(&name)?;
    if name.contains('/') {
        return Err(CliError::invalid("a new secret name must not contain '/'"));
    }
    let value = read_value()?;
    let s = Session::open()?;
    s.warn_secrets();
    s.sync_leases()?;
    let mut body = RequestBody::Add {
        name,
        value,
        agent: crate::hostinfo::agent_label(),
        vault,
        collection,
    };
    body.canonicalize()?;
    if matches!(&body, RequestBody::Add { vault: Some(_), .. }) {
        // An older manager would drop the suggestion silently.
        crate::bindings::require_capabilities(&s.api, false, false, Some(CAPABILITY_ADD_DESTINATION_V1))?;
    }
    let (result, _) = submit(&s.api, &body, deadline(wait))?;
    let w = write_result(result)?;
    println!("{}", added_message(&w));
    Ok(())
}

/// What `asm add` reports: where the operator stored the secret and how to request it.
fn added_message(w: &WriteResult) -> String {
    let collection = w.collection.as_ref().map(|c| format!(" (collection {c})")).unwrap_or_default();
    match &w.qualified_name {
        Some(qualified) => format!(
            "added {} to {}{collection}; request it as {}",
            w.name, w.vault, crate::bindings::shell_quote(&crate::bindings::binding_escape(qualified)),
        ),
        None => format!("added {} to {}{collection}; run asm get to use it", w.name, w.vault),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use asm_proto::wire::ResultFile;
    use clap::{Parser, error::ErrorKind};

    const GCLOUD_NAME: &str = "CLOUDSDK_AUTH_ACCESS_TOKEN";
    const CLOUD_SCOPE: &str = "https://www.googleapis.com/auth/cloud-platform";
    const STORAGE_SCOPE: &str = "https://www.googleapis.com/auth/devstorage.read_only";

    fn parse_get(options: &[&str]) -> Result<GetArgs, clap::Error> {
        let args = ["asm", "get"].into_iter().chain(options.iter().copied()).chain([GCLOUD_NAME, "Read demo data"]);
        let crate::Command::Get(get) = crate::Cli::try_parse_from(args)?.command else { unreachable!() };
        Ok(get)
    }

    #[test]
    fn gcloud_scope_flags_are_repeatable_comma_delimited_and_exact() {
        let both = format!("{STORAGE_SCOPE},{CLOUD_SCOPE}");
        let get = parse_get(&["--gcloud-scope", &both, "--gcloud-scope", STORAGE_SCOPE]).unwrap();
        let generation = get.generation_args.into_selectors(get.gcloud_scopes).unwrap().google.unwrap();
        assert_eq!(serde_json::to_value(generation).unwrap(), serde_json::json!({
            "provider":"gcloud", "scope":{"scopes":[CLOUD_SCOPE, STORAGE_SCOPE]}
        }));
        let get = parse_get(&[]).unwrap();
        let selectors = get.generation_args.into_selectors(get.gcloud_scopes).unwrap();
        assert!(selectors.google.is_none() && selectors.github.is_none());
        for malformed in ["", "openid", "https://www.googleapis.com/auth/a b"] {
            let flag = format!("--gcloud-scope={malformed}");
            assert!(parse_get(&[&flag]).map_or(true, |get| get.generation_args.into_selectors(get.gcloud_scopes).is_err()));
        }
    }

    #[test]
    fn gcloud_scope_flags_conflict_with_both_github_dimensions() {
        for (flag, value) in [
            ("--repositories", "acme/repo"),
            ("--permissions", "contents=read"),
        ] {
            let Err(err) = parse_get(&[flag, value, "--gcloud-scope", STORAGE_SCOPE]) else {
                panic!("{flag} accepted conflicting gcloud scope");
            };
            assert_eq!(err.kind(), ErrorKind::ArgumentConflict);
        }
    }

    #[test]
    fn managed_google_flags_require_an_exact_selector() {
        let get = parse_get(&[
            "--project", "demo-project", "--permissions", "run=read,storage=read",
            "--permissions", "storage=read",
        ]).unwrap();
        let selectors = get.generation_args.into_selectors(get.gcloud_scopes).unwrap();
        assert!(selectors.github.is_none());
        assert_eq!(serde_json::to_value(selectors.google.unwrap()).unwrap(), serde_json::json!({
            "provider":"gcloud_access","scope":{"project_id":"demo-project","permissions":["storage=read","run=read"]}
        }));
        assert_eq!(parse_get(&["--project", "demo-project"]).err().unwrap().kind(), ErrorKind::MissingRequiredArgument);
        for conflict in [("--repositories", "acme/web"), ("--gcloud-scope", STORAGE_SCOPE)] {
            let error = parse_get(&["--project", "demo-project", "--permissions", "storage=read", conflict.0, conflict.1])
                .err().unwrap();
            assert_eq!(error.kind(), ErrorKind::ArgumentConflict);
        }
        for invalid in ["storage=write", "roles/owner", CLOUD_SCOPE, "Storage=read", "", " storage=read"] {
            let parsed = parse_get(&["--project", "demo-project", "--permissions", invalid]);
            assert!(parsed.map_or(true, |get| get.generation_args.into_selectors(get.gcloud_scopes).is_err()), "{invalid:?}");
        }
    }

    fn google_selector(options: &[&str]) -> Result<GenerationSelectors, CliError> {
        let get = parse_get(&[&["--project", "demo-project"], options].concat()).unwrap();
        get.generation_args.into_selectors(get.gcloud_scopes)
    }

    #[test]
    fn state_repair_claims_are_bucket_scoped_and_need_a_v2_manager() {
        let selectors = google_selector(&["--bucket", "gs://demo-state/", "--permissions", "monitoring=read,storage=write"]).unwrap();
        assert_eq!(selectors.capability(), Some(CAPABILITY_GCLOUD_ACCESS_V2));
        assert_eq!(serde_json::to_value(selectors.google.unwrap()).unwrap(), serde_json::json!({
            "provider":"gcloud_access","scope":{
                "project_id":"demo-project","permissions":["storage=write","monitoring=read"],"bucket":"demo-state"
            }
        }));
        let read = google_selector(&["--bucket", "demo-state", "--permissions", "storage=read"]).unwrap();
        assert_eq!(read.capability(), Some(CAPABILITY_GCLOUD_ACCESS_V2));
        assert_eq!(google_selector(&["--permissions", "storage=read"]).unwrap().capability(), Some(CAPABILITY_GCLOUD_ACCESS_V1));
        assert_eq!(google_selector(&["--permissions", "monitoring=read"]).unwrap().capability(), Some(CAPABILITY_GCLOUD_ACCESS_V2));

        for (options, message) in [
            (vec!["--permissions", "storage=write"], "storage=write can overwrite and delete objects, so ASM grants it on one bucket only: add --bucket NAME"),
            (vec!["--bucket", "demo-state", "--permissions", "logs=read"], "a bucket applies only to storage claims"),
            (vec!["--bucket", "demo-state", "--permissions", "storage=read,storage=write"], "storage=write already includes storage=read"),
            (vec!["--bucket", "gs://demo-state/state.json", "--permissions", "storage=write"], "not a gs:// URL or object path"),
            (vec!["--permissions", "monitoring=write"], "the closest claims are monitoring=read (roles/monitoring.viewer)"),
            (vec!["--permissions", "roles/storage.objectUser"], "not a Google Cloud permission claim; use storage=write"),
        ] {
            let error = google_selector(&options).err().unwrap();
            assert!(error.message.contains(message), "{options:?}: {}", error.message);
        }
        let error = parse_get(&["--bucket", "demo-state", "--permissions", "storage=write"]).err().unwrap();
        assert_eq!(error.kind(), ErrorKind::MissingRequiredArgument);
    }

    #[test]
    fn get_and_exec_help_list_every_google_claim_its_role_and_the_reason_limit() {
        use clap::CommandFactory;
        for command in ["get", "exec"] {
            let mut cli = crate::Cli::command();
            let help = cli.find_subcommand_mut(command).unwrap().render_long_help().to_string();
            for permission in GcloudPermission::ALL {
                assert!(help.lines().any(|line| line.contains(permission.claim()) && line.contains(permission.role())),
                    "{command} --help lacks {}", permission.claim());
            }
            assert!(help.contains("storage=write           roles/storage.objectUser       --bucket only"), "{help}");
            assert!(help.contains("--bucket <NAME>"));
            assert!(help.contains("at most 250 characters"));
        }
    }

    #[test]
    fn github_scope_rejects_invalid_repositories_and_permissions() {
        for options in [
            vec!["--repositories", "repo"],
            vec!["--repositories", "acme/repo", "--permissions", "contents"],
            vec!["--repositories", "acme/repo", "--permissions", "contents=none"],
            vec!["--repositories", "acme/repo", "--permissions", "contents=read,contents=read"],
            vec!["--repositories", "acme/repo", "--permissions", "metadata=write"],
        ] {
            let get = parse_get(&options).unwrap();
            assert!(get.generation_args.into_selectors(get.gcloud_scopes).is_err(), "{options:?}");
        }
    }

    #[test]
    fn obsolete_github_flags_are_not_accepted_by_get_or_exec() {
        for flag in ["--permission", "--github-permission", "--github-repositories"] {
            let value = if flag == "--github-repositories" { "acme/web" } else { "contents=read" };
            let Err(error) = parse_get(&[flag, value]) else {
                panic!("get accepted {flag}");
            };
            assert_eq!(error.kind(), ErrorKind::UnknownArgument);
            let Err(error) = crate::Cli::try_parse_from(["asm", "exec", flag, value, "GH_TOKEN", "--", "gh"]) else {
                panic!("exec accepted {flag}");
            };
            assert_eq!(error.kind(), ErrorKind::UnknownArgument);
        }
    }

    #[test]
    fn get_block_format() {
        let mut r = GetResult {
            lease_id: "l".into(),
            mode: LeaseMode::Sentinel,
            hosts: vec!["api.github.com".into(), "*.githubusercontent.com".into()],
            expires_at: Some("2026-11-16T12:34:56Z".into()),
            generation: None,
            operator_selected_grant: false,
            broader_lease_reuse: false,
            credential_expires_at: None,
            credential_version: None,
            generator_name: None,
            login: None,
            files: vec![ResultFile {
                field: "value".into(),
                relative_path: "T".into(),
                content: "x".into(),
                substituted: Some(false),
            }],
        };
        let p = vec![PathBuf::from("/run/user/1000/asm/secrets/GITHUB_TOKEN")];
        assert_eq!(
            get_block(&r, &p),
            "mode: sentinel\nhosts: api.github.com,*.githubusercontent.com\nexpires: 2026-11-16T12:34:56Z\n/run/user/1000/asm/secrets/GITHUB_TOKEN\n"
        );
        r.login = Some(LoginScope { url: "https://example.com/session".into() });
        assert_eq!(
            get_block(&r, &p),
            "mode: sentinel\nhosts: api.github.com,*.githubusercontent.com\nexpires: 2026-11-16T12:34:56Z\nlease: l\nlogin: https://example.com/session (single use; routed through asm until 2026-11-16T12:34:56Z)\n/run/user/1000/asm/secrets/GITHUB_TOKEN\n"
        );
        r.login = None;
        r.mode = LeaseMode::Raw;
        r.hosts.clear();
        r.expires_at = None;
        assert_eq!(
            get_block(&r, &[]),
            "mode: raw\nhosts: none (raw value)\nexpires: never\n"
        );
    }

    #[test]
    fn login_grants_must_match_the_request() {
        let file = |field: &str, substituted| ResultFile {
            field: field.into(),
            relative_path: format!("work/Site.{field}"),
            content: match field {
                "password" => "asm_0123456789012345678901234567890123456789",
                "totp" => "012345",
                _ => "user",
            }.into(),
            substituted: Some(substituted),
        };
        let url = "https://login.example.test/session";
        let ok = GetResult {
            lease_id: "11111111-2222-4333-8444-555555555555".into(),
            mode: LeaseMode::Sentinel,
            hosts: vec!["login.example.test".into()],
            expires_at: Some("2999-01-01T00:00:00Z".into()),
            generation: None,
            operator_selected_grant: false,
            broader_lease_reuse: false,
            credential_expires_at: None,
            credential_version: None,
            generator_name: None,
            login: Some(LoginScope { url: url.into() }),
            files: vec![file("username", false), file("password", true), file("totp", false)],
        };
        let host = "login.example.test";
        assert_eq!(check_login_grant(&ok, url, host), Ok(asm_proto::time::parse_unix("2999-01-01T00:00:00Z").unwrap()));
        let only_password = GetResult { files: vec![file("password", true)], ..ok.clone() };
        assert!(check_login_grant(&only_password, url, host).is_ok());
        for bad in [
            GetResult { login: None, ..ok.clone() },
            GetResult { login: Some(LoginScope { url: "https://login.example.test/other".into() }), ..ok.clone() },
            GetResult { mode: LeaseMode::Raw, ..ok.clone() },
            GetResult { hosts: vec!["*.example.test".into()], ..ok.clone() },
            GetResult { expires_at: None, ..ok.clone() },
            GetResult { expires_at: Some("2000-01-01T00:00:00Z".into()), ..ok.clone() },
            GetResult { lease_id: "not-a-lease".into(), ..ok.clone() },
            GetResult { files: vec![file("password", true), file("password", true)], ..ok.clone() },
            GetResult { files: vec![file("username", false), file("password", false)], ..ok.clone() },
            GetResult { files: vec![file("username", true), file("password", true)], ..ok.clone() },
            GetResult { files: vec![file("password", true), file("note", false)], ..ok.clone() },
            GetResult { files: vec![file("username", false)], ..ok.clone() },
        ] {
            assert_eq!(
                check_login_grant(&bad, url, host).unwrap_err().message,
                "error: the manager returned a different login grant than requested"
            );
        }
    }

    #[test]
    fn host_parsing() {
        let h =
            parse_hosts(&["API.github.com".into(), " ".into(), "*.example.com".into()]).unwrap();
        assert_eq!(h, vec!["*.example.com", "api.github.com"]);
        assert!(parse_hosts(&["https://x".into()]).is_err());
    }

    #[test]
    fn pending_windows() {
        let now = 1_000_000;
        let at = |s: i64| asm_proto::time::fmt_unix(now + s);
        let m = EXPIRY_MARGIN;
        // The manager's expiry wins when it fits the lifetime (a re-attached request).
        assert_eq!(
            pending_window(Some(&at(300)), 600, now),
            Duration::from_secs(300) + m
        );
        assert_eq!(
            pending_window(Some(&at(600)), 600, now),
            Duration::from_secs(600) + m
        );
        // Clock skew: already past, or longer than the lifetime → the lifetime.
        assert_eq!(
            pending_window(Some(&at(-30)), 600, now),
            Duration::from_secs(600) + m
        );
        assert_eq!(
            pending_window(Some(&at(5000)), 600, now),
            Duration::from_secs(600) + m
        );
        // Only one of them sent.
        assert_eq!(pending_window(None, 120, now), Duration::from_secs(120) + m);
        assert_eq!(
            pending_window(Some(&at(90)), 0, now),
            Duration::from_secs(90) + m
        );
        // Neither (an older manager) → 600 s.
        assert_eq!(pending_window(None, 0, now), FALLBACK_WAIT);
        assert_eq!(pending_window(Some("garbage"), 0, now), FALLBACK_WAIT);
    }

    #[test]
    fn lifetimes() {
        assert_eq!(fmt_lifetime(600), "10 minutes");
        assert_eq!(fmt_lifetime(60), "1 minute");
        assert_eq!(fmt_lifetime(90), "90 seconds");
    }
}
