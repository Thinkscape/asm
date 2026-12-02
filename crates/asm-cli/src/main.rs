//! `asm`: the Agents Secrets Manager CLI for agent machines.

mod api;
mod bindings;
mod browser;
mod delivery;
mod error;
mod exec;
mod files;
mod gh;
mod hostinfo;
mod login;
mod pair;
mod proxy;
mod reaper;
mod requests;
mod router;
mod service;
mod skill;
mod ssh;
mod state;
mod tls;

use clap::{Parser, Subcommand};

#[derive(Clone, clap::ValueEnum)]
enum AddItemType {
    /// Store the value in a Secure Note on Bitwarden, or as a generic secret elsewhere.
    Note,
    /// Store the value as the password of a Bitwarden Login.
    Login,
}

#[derive(Parser)]
#[command(
    name = "asm",
    version,
    about = "Agents Secrets Manager: request secrets from the operator's manager"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Pair this machine with a manager (default port 7411). While the manager still
    /// accepts this machine's pairing, prints "already paired" and does nothing.
    Pair {
        /// Pair again even though the current pairing still works (the manager keeps the
        /// same host record and issues a new token).
        #[arg(long)]
        force: bool,
        /// Manager address: <hostname>[:port].
        manager: String,
        /// Unattended pairing code (asm-…); also read from $ASM_PAIRING_CODE.
        pairing_code: Option<String>,
    },
    /// List the secrets you can request, or saved browser login origins with --sites.
    List {
        /// List saved HTTPS origins from exposed password logins instead of secret names.
        #[arg(long)]
        sites: bool,
        /// Print the secret catalog or login sites as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Request a lease on a secret and write its files.
    #[command(after_help = "Browser grant: asm get --login-url URL --reason TEXT [--site HTTPS_ORIGIN] [--account USERNAME_OR_EMAIL]")]
    Get(requests::GetArgs),
    /// Run a command with approved credentials in its environment, without token files.
    Exec(exec::ExecArgs),
    /// Change a secret; the new value is read from stdin.
    Update {
        /// Field to change (default: password for logins, the only field otherwise).
        #[arg(long)]
        field: Option<String>,
        /// Stop waiting for the operator after this many seconds (exit 4 while still
        /// pending). Default: until the request expires on the manager (typically 10 min).
        #[arg(long)]
        wait: Option<u64>,
        name: String,
    },
    /// Add a new secret; the value is read from stdin. The operator picks where it is
    /// stored; --vault and --collection only suggest a destination.
    Add {
        /// Item type; login requires a Bitwarden vault.
        #[arg(long = "type", value_enum, default_value = "note")]
        item_type: AddItemType,
        /// Stop waiting for the operator after this many seconds (exit 4 while still
        /// pending). Default: until the request expires on the manager (typically 10 min).
        #[arg(long)]
        wait: Option<u64>,
        /// Suggest the vault to store it in (a vault name from asm list).
        #[arg(long)]
        vault: Option<String>,
        /// Suggest the Bitwarden collection, by name, in the suggested vault.
        #[arg(long, requires = "vault")]
        collection: Option<String>,
        name: String,
    },
    /// Show the proxy addresses, which one is reachable, and the CA files (information only).
    ProxyInfo {
        #[arg(long)]
        json: bool,
    },
    /// Print shell code that points HTTP clients at the proxy: eval "$(asm proxy-env)".
    /// Prints nothing on stdout (and exits 1) when no proxy address is reachable.
    ProxyEnv {
        /// Output syntax.
        #[arg(long, value_enum, default_value = "posix")]
        shell: proxy::Shell,
        /// Print code that removes the variables instead.
        #[arg(long)]
        unset: bool,
    },
    /// Check pairing, connectivity, files and the proxy.
    Doctor {
        /// HTTPS URL fetched through the proxy.
        #[arg(long, default_value = "https://example.com/")]
        probe_url: String,
    },
    /// Sign in to a website on the manager's Mac (the operator approves and the manager
    /// fills the vault login there) and receive the browser storage state.
    #[command(after_help = "Usage example: asm login https://app.example/login --reason \"Sign in\" --account user@example.com")]
    Login(login::LoginArgs),
    /// Refresh the one-time code for an existing browser login grant without another approval.
    Totp {
        /// Lease ID returned by `asm get --login-url`.
        lease_id: String,
        /// Print delivery metadata and the code file's path as JSON (not the code).
        #[arg(long)]
        json: bool,
    },
    /// Set up browsers for login grants: route their HTTPS through asm's proxy router and
    /// trust the asm browser CA.
    #[command(subcommand)]
    Browser(browser::BrowserCommand),
    /// Local HTTPS proxy for browsers: routes sites with an active login grant through
    /// the manager's proxy (installed by asm browser install).
    #[command(hide = true, name = "proxy-router", subcommand)]
    ProxyRouter(router::RouterCommand),
    /// Use the GitHub CLI (gh) through the manager: a gh shim that adds GitHub App tokens
    /// for the repositories you add.
    #[command(subcommand)]
    Gh(gh::GhCommand),
    /// Install the agent skill shipped with this CLI into agents' skill folders.
    #[command(subcommand)]
    Skill(skill::SkillCommand),
    /// SSH access to the operator's hosts
    #[command(subcommand)]
    Ssh(ssh::SshCommand),
    /// Delete the files of ended leases in the background (started by other commands).
    #[command(hide = true)]
    Reap {
        /// Secrets directory (default: as for the other commands).
        #[arg(long)]
        dir: Option<std::path::PathBuf>,
    },
}

fn main() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let cli = Cli::parse();
    let result = match cli.command {
        Command::Pair {
            force,
            manager,
            pairing_code,
        } => pair::run(&manager, pairing_code, force),
        Command::List { sites: true, json } => login::list_sites(json),
        Command::List { sites: false, json } => requests::list(json),
        Command::Get(args) => {
            if args.no_reaper {
                reaper::disable();
            }
            requests::get(args)
        }
        Command::Exec(args) => exec::run(args),
        Command::Update { field, wait, name } => requests::update(field, wait, name),
        Command::Add { wait, vault, collection, item_type, name } => requests::add(
            wait, vault, collection,
            match item_type {
                AddItemType::Note => asm_proto::wire::AddItemType::Note,
                AddItemType::Login => asm_proto::wire::AddItemType::Login,
            },
            name,
        ),
        Command::ProxyInfo { json } => proxy::proxy_info(json),
        Command::ProxyEnv { shell, unset } => proxy::proxy_env(shell, unset),
        Command::Doctor { probe_url } => proxy::doctor(&probe_url),
        Command::Reap { dir } => reaper::run(dir),
        Command::Skill(cmd) => skill::run(cmd),
        Command::ProxyRouter(cmd) => router::run(cmd),
        Command::Login(args) => login::run(args),
        Command::Totp { lease_id, json } => requests::totp(lease_id, json),
        Command::Browser(cmd) => browser::run(cmd),
        Command::Gh(cmd) => gh::run(cmd),
        Command::Ssh(cmd) => ssh::run(cmd),
    };
    if let Err(e) = result {
        if !e.message.is_empty() {
            eprintln!("{}", e.message);
        }
        std::process::exit(e.exit);
    }
}
