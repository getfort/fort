//! `fort admin …` (design/11 §3.11, design/18 §6).

use clap::Subcommand;

/// `fort admin …`.
#[derive(Subcommand, Debug)]
pub enum AdminCmd {
    /// Create the first administrator (no-op if one exists).
    Bootstrap,
    /// Break-glass admin token over the admin socket.
    Recover,
    /// Local accounts: add a person, or issue a new temporary password (needs `--local-auth`).
    #[command(subcommand)]
    Local(LocalCmd),
    /// An operational service account with a long-lived token for the person who runs the install.
    #[command(subcommand)]
    OpsAccount(OpsAccountCmd),
}

/// The roles a preset binds.
#[derive(clap::ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum PresetArg {
    /// Sets up and runs an install (projects, agents, tools, policy, providers, ledger read);
    /// never approves.
    Provisioner,
}

/// `fort admin ops-account …`: root only; the token goes to a private file, never the terminal.
#[derive(Subcommand, Debug, Clone)]
pub enum OpsAccountCmd {
    /// Create the account, bind its roles, and write its token to the invoking user's
    /// credentials file.
    Create {
        /// The account name.
        name: String,
        /// A role to bind, as `ROLE` (global) or `ROLE@project:<id>`; repeat for more.
        #[arg(long = "role", value_name = "ROLE[@SCOPE]")]
        roles: Vec<String>,
        /// Create the `local-provisioner` role if it is absent and bind it globally.
        #[arg(long, value_enum)]
        preset: Option<PresetArg>,
        /// How long the token lasts.
        #[arg(long, default_value = "90d", value_name = "DURATION")]
        ttl: String,
        /// The credentials context the token is written to.
        #[arg(long, default_value = "local", value_name = "NAME")]
        context: String,
    },
}

/// `fort admin local …`: root only; the password goes to a private file, never the terminal.
#[derive(Subcommand, Debug, Clone)]
pub enum LocalCmd {
    /// Create a local account with its roles and write its one-time password to a private file.
    Create {
        /// The account name: 2 to 63 characters, lowercase letters, digits and dashes.
        username: String,
        /// The person the account is for, as an email address. One person holds one local
        /// account, so two local accounts count as two people (APR-003).
        #[arg(long, value_name = "EMAIL")]
        person: String,
        /// A role to bind, as `ROLE` (global) or `ROLE@project:<id>`; repeat for more.
        #[arg(long = "role", value_name = "ROLE[@SCOPE]", required = true)]
        roles: Vec<String>,
    },
    /// Record the person of an account made before Fort kept one (the first administrator, or an
    /// older account). Until then it cannot confirm an approval or an apply. Once recorded, a
    /// person is never changed.
    Attest {
        /// The account's principal id.
        principal_id: String,
        /// The person the account is for, as an email address.
        #[arg(long, value_name = "EMAIL")]
        person: String,
    },
    /// A new temporary password for an existing account (also finishes an earlier install whose
    /// password was not delivered). A disabled account is revoked first: enable it, then run again.
    Reset {
        /// The account's principal id.
        principal_id: String,
    },
    /// Activate a delivery staged by `fort up --local-delivery handoff` (M25e), once the
    /// temporary password has been handed over. Idempotent.
    Finalize {
        /// The account's principal id.
        principal_id: String,
        /// The credential epoch the handoff file names.
        #[arg(long, value_parser = clap::value_parser!(i64).range(1..))]
        epoch: i64,
    },
}

impl AdminCmd {
    /// The command's name as typed.
    pub fn path(&self) -> &'static str {
        match self {
            Self::Bootstrap => "admin bootstrap",
            Self::Recover => "admin recover",
            Self::Local(LocalCmd::Create { .. }) => "admin local create",
            Self::Local(LocalCmd::Reset { .. }) => "admin local reset",
            Self::Local(LocalCmd::Attest { .. }) => "admin local attest",
            Self::Local(LocalCmd::Finalize { .. }) => "admin local finalize",
            Self::OpsAccount(OpsAccountCmd::Create { .. }) => "admin ops-account create",
        }
    }
}
