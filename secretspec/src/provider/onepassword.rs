use crate::SecretBytes;
use crate::provider::{Address, Provider, ProviderCredentials, ProviderUrl, credential_or_env};
use crate::{Result, SecretSpecError};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::process::Command;

/// Represents a OnePassword item retrieved from the CLI.
///
/// This struct deserializes the JSON output from the `op item get` command
/// and contains an array of fields that hold the actual secret data.
#[derive(Debug, Deserialize)]
struct OnePasswordItem {
    /// Stable item identifier returned by batched `op item get` calls.
    ///
    /// Single-item reads only need the fields, so this remains optional for
    /// compatibility with older CLI output and focused parser fixtures.
    id: Option<String>,
    /// Collection of fields within the OnePassword item.
    /// Each field represents a piece of data stored in the item.
    fields: Vec<OnePasswordField>,
}

/// Represents a single field within a OnePassword item.
///
/// Fields can contain various types of data such as passwords, strings,
/// or concealed values. The field's label is used to identify specific
/// data within an item.
#[derive(Debug, Deserialize)]
struct OnePasswordField {
    /// Unique identifier for the field within the item.
    id: String,
    /// The type of field (e.g., "STRING", "CONCEALED", "PASSWORD").
    #[serde(rename = "type")]
    field_type: String,
    /// Optional human-readable label for the field.
    /// Used to identify fields like "value", "password", etc.
    label: Option<String>,
    /// The actual value stored in the field.
    /// May be None for certain field types.
    value: Option<String>,
    /// The section the field lives under, when it has one.
    section: Option<OnePasswordSection>,
}

/// The section a field belongs to, as reported by `op item get --format json`.
#[derive(Debug, Deserialize)]
struct OnePasswordSection {
    id: Option<String>,
    label: Option<String>,
}

/// Template for creating new OnePassword items via the CLI.
///
/// This struct is serialized to JSON and passed to the `op item create` command
/// using the `--template` flag. It defines the structure and metadata for
/// new secure note items that store secrets.
#[derive(Debug, Serialize)]
struct OnePasswordItemTemplate {
    /// The title of the item, formatted as "secretspec/{project}/{profile}/{key}".
    title: String,
    /// The category of the item. Always "SECURE_NOTE" for secretspec items.
    category: String,
    /// Collection of fields to include in the item.
    /// Contains project, key, and value fields.
    fields: Vec<OnePasswordFieldTemplate>,
    /// Tags to help organize and identify secretspec items.
    /// Includes "automated" and the project name.
    tags: Vec<String>,
}

/// Template for individual fields when creating OnePassword items.
///
/// Each field represents a piece of data to store in the item.
/// Used within OnePasswordItemTemplate to define the item's content.
#[derive(Debug, Serialize)]
struct OnePasswordFieldTemplate {
    /// Human-readable label for the field (e.g., "project", "key", "value").
    label: String,
    /// The field type, "STRING" for metadata or "CONCEALED" for the secret.
    #[serde(rename = "type")]
    field_type: String,
    /// The actual value to store in the field.
    value: String,
}

/// The item/field coordinates a native address resolves against 1Password,
/// consumed by the `op read` / `op item edit` command paths. Built from a
/// secret's `ref` table (see [`crate::config::NativeAddress`]); the vault is
/// resolved separately (the address's `vault` key or the store's default).
#[derive(Debug)]
pub struct SecretReference {
    /// The item name or UUID.
    pub item: String,
    /// Optional section the field lives under.
    pub section: Option<String>,
    /// The field label or ID to read and write.
    pub field: String,
}

/// Whether `name` can be written verbatim in an `op://` secret reference.
///
/// 1Password only allows alphanumerics, `-`, `_`, `.` and whitespace in the
/// vault, item, section and field segments; anything else (a `:` in a vault,
/// a `/` in an item title, ...) cannot be expressed and must be resolved by
/// looking the item up through `op item get` instead.
fn is_op_uri_safe(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_alphanumeric() || c.is_whitespace() || matches!(c, '-' | '_' | '.'))
}

/// Whether every segment of a field reference can be expressed as `op://`.
fn reference_is_op_uri_safe(vault: &str, reference: &SecretReference) -> bool {
    is_op_uri_safe(vault)
        && is_op_uri_safe(&reference.item)
        && is_op_uri_safe(&reference.field)
        && reference.section.as_deref().is_none_or(is_op_uri_safe)
}

/// A field reference queued for `op inject`, carrying the vault and item
/// strings the render site already resolved. The URI is built from these
/// same strings and is never re-parsed to recover them: item titles may
/// contain `/`, which would make splitting the URI ambiguous.
#[derive(Debug, Clone)]
struct BatchRef {
    uri: String,
    vault: String,
    item: String,
}

/// Collision-resistant framing around each `op inject` expression.
///
/// Inject performs textual replacement, so formats such as JSON cannot safely
/// carry arbitrary secret text without a format-aware escaping guarantee. These
/// per-call markers preserve newlines and punctuation verbatim. Parsing also
/// requires each marker exactly once and in order, preventing shifted values.
#[derive(Debug)]
struct InjectTemplate {
    input: String,
    frames: Vec<(String, String)>,
}

impl InjectTemplate {
    fn new(reference_uris: &[String], nonce: &str) -> Self {
        let mut input = String::new();
        let mut frames = Vec::with_capacity(reference_uris.len());

        for (index, reference_uri) in reference_uris.iter().enumerate() {
            let start = format!("__SECRETSPEC_OP_{nonce}_{index}_START__");
            let end = format!("__SECRETSPEC_OP_{nonce}_{index}_END__");
            input.push_str(&start);
            input.push_str("{{ ");
            input.push_str(reference_uri);
            input.push_str(" }}");
            input.push_str(&end);
            frames.push((start, end));
        }

        Self { input, frames }
    }

    fn parse(&self, output: &str) -> Result<Vec<String>> {
        for (start, end) in &self.frames {
            if output.matches(start).count() != 1 || output.matches(end).count() != 1 {
                return Err(Self::malformed_output());
            }
        }

        let mut remaining = output;
        let mut values = Vec::with_capacity(self.frames.len());
        for (start, end) in &self.frames {
            let Some(after_start) = remaining.strip_prefix(start) else {
                return Err(Self::malformed_output());
            };
            let Some((value, after_end)) = after_start.split_once(end) else {
                return Err(Self::malformed_output());
            };
            values.push(value.to_string());
            remaining = after_end;
        }

        // `op inject` terminates stdout with one newline even when its input
        // does not. Accept only that exact transport suffix so whitespace in
        // the framed secret values remains untouched.
        if !matches!(remaining, "" | "\n" | "\r\n") {
            return Err(Self::malformed_output());
        }

        Ok(values)
    }

    fn malformed_output() -> SecretSpecError {
        SecretSpecError::ProviderOperationFailed(
            "1Password CLI returned malformed output from 'op inject'".to_string(),
        )
    }
}

/// Configuration for the OnePassword provider.
///
/// This struct contains all the necessary configuration options for
/// interacting with OnePassword CLI. It supports both interactive authentication
/// and service account tokens for automated workflows.
///
/// # Examples
///
/// ```ignore
/// # use secretspec::provider::onepassword::OnePasswordConfig;
/// // Using default configuration (interactive auth)
/// let config = OnePasswordConfig::default();
///
/// // With a specific vault
/// let config = OnePasswordConfig {
///     default_vault: Some("Development".to_string()),
///     ..Default::default()
/// };
///
/// // With service account token for CI/CD
/// let config = OnePasswordConfig {
///     service_account_token: Some("ops_eyJzaWduSW...".to_string()),
///     ..Default::default()
/// };
/// ```
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OnePasswordConfig {
    /// Optional account shorthand (for multiple accounts).
    ///
    /// Used with the `--account` flag when you have multiple OnePassword
    /// accounts configured. This should match the shorthand shown in
    /// `op account list`.
    pub account: Option<String>,
    /// Default vault to use when profile is "default".
    ///
    /// If not set, defaults to "Private" for the default profile.
    /// For non-default profiles, the profile name is used as the vault name.
    pub default_vault: Option<String>,
    /// Service account token (alternative to interactive auth).
    ///
    /// When set, this token is passed via the OP_SERVICE_ACCOUNT_TOKEN
    /// environment variable to authenticate without user interaction.
    /// Ideal for CI/CD environments.
    pub service_account_token: Option<String>,
    /// Optional folder prefix format string for organizing secrets in OnePassword.
    ///
    /// Supports placeholders: {project}, {profile}, and {key}.
    /// Defaults to "secretspec/{project}/{profile}/{key}" if not specified.
    pub folder_prefix: Option<String>,
    /// Whether `op` may use a 1Password Connect server: the URI's `connect`
    /// query parameter.
    #[serde(default)]
    pub connect: ConnectUse,
}

/// Whether a provider's `op` calls may use a 1Password Connect server, set by
/// the URI's `connect` query parameter.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ConnectUse {
    /// `connect=env`, the default: `op` uses a Connect server when
    /// `OP_CONNECT_HOST` and `OP_CONNECT_TOKEN` configure one.
    #[default]
    Env,
    /// `connect=never`: every `op` call, read or write, runs without
    /// `OP_CONNECT_HOST` and `OP_CONNECT_TOKEN`, so no answer comes from a
    /// Connect server's cache whatever the environment holds.
    Never,
    /// `connect=require`: the provider reads only through a Connect server
    /// and never reaches the 1Password account. Each `op` call receives
    /// `OP_CONNECT_HOST` and `OP_CONNECT_TOKEN` and runs without
    /// `OP_SERVICE_ACCOUNT_TOKEN` (and, as every call, without
    /// `OP_SESSION_*`). A call fails without running `op` when either Connect
    /// variable is unset or empty, and every write, and every account-only
    /// command such as a vault or item listing, is refused without running
    /// `op`. Connect can lag the account, so this does not prove a value is
    /// current; it only guarantees the read never reaches the account.
    Require,
}

impl ConnectUse {
    const PARAMETER: &str = "connect";

    fn parse(value: &str) -> Result<Self> {
        match value {
            "env" => Ok(Self::Env),
            "never" => Ok(Self::Never),
            "require" => Ok(Self::Require),
            other => Err(SecretSpecError::ProviderOperationFailed(format!(
                "1Password query parameter `connect` must be `env`, `never` or `require`, not \
                 `{other}`"
            ))),
        }
    }

    /// The URI query a non-default value adds; `env` adds none.
    fn query(self) -> Option<&'static str> {
        match self {
            Self::Env => None,
            Self::Never => Some("?connect=never"),
            Self::Require => Some("?connect=require"),
        }
    }
}

/// The error a `connect=require` provider returns, without running `op`, when
/// either Connect variable is unset or empty. It names the variables, never
/// their values.
const CONNECT_REQUIRED_UNSET: &str =
    "connect=require but OP_CONNECT_HOST/OP_CONNECT_TOKEN are not set (both must be non-empty)";

/// The error a `connect=require` provider returns, without running `op`, for
/// a write.
const CONNECT_REQUIRED_READ_ONLY: &str = "connect=require: this 1Password provider reads only \
     through 1Password Connect and never writes; write through a provider URI without \
     `connect=require`";

impl TryFrom<&ProviderUrl> for OnePasswordConfig {
    type Error = SecretSpecError;

    fn try_from(url: &ProviderUrl) -> std::result::Result<Self, Self::Error> {
        let scheme = url.scheme();

        match scheme {
            "1password" => {
                return Err(SecretSpecError::ProviderOperationFailed(
                    "Invalid scheme '1password'. Use 'onepassword' instead (e.g., onepassword://vault)".to_string()
                ));
            }
            "onepassword" | "onepassword+token" | "op" => {}
            _ => {
                return Err(SecretSpecError::ProviderOperationFailed(format!(
                    "Invalid scheme '{}' for OnePassword provider",
                    scheme
                )));
            }
        }

        // The `onepassword+token://token@vault` form carried a service account
        // token in the URI, which then travelled into committed manifests,
        // shell history, and CI logs. The token now comes from a provider
        // credential or the environment; the scheme itself
        // (`onepassword+token://vault`) still selects service account auth.
        // Checked for both userinfo positions, since the token was accepted in
        // either, and independently of the host so it cannot be reached only
        // through a vault-bearing URI.
        if scheme == "onepassword+token" && (!url.username().is_empty() || url.password().is_some())
        {
            return Err(SecretSpecError::ProviderOperationFailed(
                "onepassword+token:// no longer accepts the service account token in the \
                 URI, because a URI reaches committed manifests, shell history, and CI \
                 logs. Keep the scheme without the token \
                 (`onepassword+token://<vault>`) and supply the token as the \
                 `service_account_token` provider credential (`secretspec config provider \
                 login <alias>`, or `credentials = { service_account_token = \"keyring\" }` \
                 on the alias), or set OP_SERVICE_ACCOUNT_TOKEN. See \
                 https://secretspec.dev/providers/onepassword/#provider-credentials"
                    .to_string(),
            ));
        }

        let mut config = Self::default();

        // Parse URL components for account@vault format, ignoring dummy localhost
        if let Some(host) = url.host()
            && host != "localhost"
        {
            let username = url.username();

            // Check if we have username (account) information
            if !username.is_empty() {
                config.account = Some(username);
                config.default_vault = Some(host);
            } else {
                // No username, so the host is the vault
                config.default_vault = Some(host);
            }
        }

        // Item paths (the `op://vault/item/field` form earlier iterations
        // accepted, including via `onepassword://`) are rejected with the
        // exact `ref` table translation, instead of being silently ignored
        // and reading the conventional layout.
        let path = url.path();
        let path = path.trim_matches('/');
        if !path.is_empty() || scheme == "op" {
            let vault = config.default_vault.as_deref().unwrap_or("<vault>");
            let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
            let hint = match segments.as_slice() {
                [item, field] => {
                    crate::config::ref_table_hint(Some(vault), item, None, Some(field))
                }
                [item, section, field] => {
                    crate::config::ref_table_hint(Some(vault), item, Some(section), Some(field))
                }
                _ => crate::config::ref_table_hint(Some(vault), "<item>", None, Some("<field>")),
            };
            return Err(SecretSpecError::ProviderOperationFailed(format!(
                "1Password items are addressed with a secret's `ref`, not in the provider URI: \
                 use providers = [\"onepassword://{vault}\"] with {hint}"
            )));
        }

        let mut connect = None;
        for (key, value) in url.query_pairs() {
            if key != ConnectUse::PARAMETER {
                return Err(SecretSpecError::ProviderOperationFailed(format!(
                    "unknown 1Password query parameter '{key}'; the supported parameter is \
                     `connect`"
                )));
            }
            if connect.replace(ConnectUse::parse(&value)?).is_some() {
                return Err(SecretSpecError::ProviderOperationFailed(
                    "duplicate 1Password query parameter 'connect'".to_string(),
                ));
            }
        }
        config.connect = connect.unwrap_or_default();

        Ok(config)
    }
}

/// Detects if running on Windows Subsystem for Linux 2.
///
/// Checks if the system is running on WSL2 by reading `/proc/sys/kernel/osrelease`
/// and looking for the `-microsoft-standard-WSL2` suffix.
///
/// # Returns
///
/// * `true` - Running on WSL2
/// * `false` - Not running on WSL2 or unable to determine
#[cfg(target_os = "linux")]
fn is_wsl2() -> bool {
    std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .ok()
        .map(|content| content.trim().ends_with("-microsoft-standard-WSL2"))
        .unwrap_or(false)
}

#[cfg(not(target_os = "linux"))]
fn is_wsl2() -> bool {
    false
}

/// Removes any `OP_SESSION_*` env vars from a spawned `op` invocation.
///
/// `op` treats `OP_SESSION_<account>` as the authoritative session and will not
/// fall back to the desktop app's biometric flow when those tokens expire,
/// returning `"account is not signed in"` instead. Stripping them lets the
/// desktop integration (Settings → Developer → Integrate with 1Password CLI)
/// handle unlock automatically. See
/// <https://github.com/cachix/secretspec/issues/80>.
const OP_NOT_INSTALLED_HELP: &str = "OnePassword CLI (op) is not installed.\n\n\
    To install it:\n  \
    - macOS: brew install 1password-cli\n  \
    - Linux: Download from https://1password.com/downloads/command-line/\n  \
    - Windows: Download from https://1password.com/downloads/command-line/\n  \
    - NixOS: nix-env -iA nixpkgs.onepassword\n\n\
    Then enable desktop integration in the 1Password app under\n  \
    Settings → Developer → \"Integrate with 1Password CLI\".";

const AUTH_REQUIRED_HELP: &str = "OnePassword authentication required.\n\n\
    Recommended: enable desktop integration in the 1Password app under\n  \
    Settings → Developer → \"Integrate with 1Password CLI\", then unlock the app.\n\n\
    Alternatives:\n  \
    - Service account (CI): set OP_SERVICE_ACCOUNT_TOKEN or use the onepassword+token:// scheme\n  \
    - Manual signin: run 'eval $(op signin)' (session expires after 30 minutes of inactivity)";

fn strip_op_session_env(cmd: &mut Command) {
    for (key, _) in std::env::vars_os() {
        if key.to_string_lossy().starts_with("OP_SESSION_") {
            cmd.env_remove(&key);
        }
    }
}

/// Provider implementation for OnePassword password manager.
///
/// This provider integrates with OnePassword CLI (`op`) to store and retrieve
/// secrets. It organizes secrets in a hierarchical structure within OnePassword
/// items using a configurable format string that defaults to: `secretspec/{project}/{profile}/{key}`.
///
/// A secret with native `ref` coordinates instead reads the referenced item
/// field via `op read` and writes it via `op item edit`, ignoring the layout
/// above. See [`SecretReference`].
///
/// # Authentication
///
/// The provider supports three authentication methods, in order of preference:
///
/// 1. **Desktop app integration** (recommended for local dev): enable
///    Settings → Developer → "Integrate with 1Password CLI" in the desktop app.
///    `op` calls are unlocked via biometrics with no shell session needed.
/// 2. **Service Account Tokens**: For CI/CD, configure a token in the config
///    or set `OP_SERVICE_ACCOUNT_TOKEN`.
/// 3. **Manual signin** (legacy): run `eval $(op signin)`. The provider strips
///    `OP_SESSION_*` env vars before spawning `op` so that expired session
///    tokens fall back to desktop integration instead of erroring.
///
/// # 1Password Connect
///
/// When `OP_CONNECT_HOST` and `OP_CONNECT_TOKEN` are both set, `op` reads
/// through that Connect server instead. Connect refuses `op vault list`,
/// `op item list`, `op item create` and `op item edit`, so with a Connect
/// server the provider skips the auth probe, reads whole items by title with
/// `op item get` instead of listing the vault, and sends writes through the
/// service account token when one is in effect, removing the two Connect
/// variables for those calls only. Without a service account token a write
/// still goes to Connect and fails with `op`'s own refusal.
///
/// A URI with `?connect=never` (for example
/// `onepassword+token://vault?connect=never`) keeps every call off Connect:
/// each `op` call runs without the two Connect variables, and the provider
/// behaves exactly as it does when they are unset. A store whose reads decide
/// what it writes next can use it so none of those reads comes from a Connect
/// server's cache.
///
/// A URI with `?connect=require` is the opposite: a read-only provider whose
/// every `op` call goes to Connect and never to the account. Each call gets
/// the two Connect variables and runs without `OP_SERVICE_ACCOUNT_TOKEN`; it
/// fails without running `op` when either variable is unset or empty, and
/// every write (and any account-only command) is refused without running
/// `op`. The auth probe is skipped as for any Connect read. It only keeps
/// reads off the account: a Connect answer is a value the account held at
/// some moment, and `connect=require` does not prove it is current.
///
/// # Storage Structure
///
/// Secrets are stored as Secure Note items in OnePassword with:
/// - Title: formatted according to folder_prefix configuration
/// - Category: SECURE_NOTE
/// - Fields: project, key, value
/// - Tags: "automated", {project}
///
/// # Example Usage
///
/// ```ignore
/// # Desktop integration (recommended): enable in 1Password app, then:
/// secretspec set MY_SECRET --provider onepassword://Development
///
/// # Service account token
/// export OP_SERVICE_ACCOUNT_TOKEN="ops_eyJzaWduSW..."
/// secretspec get MY_SECRET --provider onepassword+token://Development
/// ```
pub struct OnePasswordProvider {
    /// Configuration for the provider including auth settings and default vault.
    config: OnePasswordConfig,
    /// The OnePassword CLI command to use (either "op" or a custom path).
    op_command: String,
    /// Credentials supplied by the provider alias.
    credentials: ProviderCredentials,
    /// Whether `op` uses a 1Password Connect server: the URI allows it
    /// ([`ConnectUse::Env`]) and `OP_CONNECT_HOST` and `OP_CONNECT_TOKEN` were
    /// both set and non-empty when the provider was built. `op` receives this
    /// process's environment with only `OP_SESSION_*` removed, so it sees the
    /// same two variables; under [`ConnectUse::Never`] it sees neither.
    /// Always true under [`ConnectUse::Require`], whose every call is checked
    /// for, and given, the two variables when it runs.
    connect_server: bool,
    #[cfg(test)]
    command_override: Option<std::sync::Arc<TestOpCommandOverride>>,
}

/// Which authentication an `op` call uses.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum OpRoute {
    /// The environment as given: through a Connect server when one is
    /// configured.
    Ambient,
    /// Item creation and editing, which `op` refuses through Connect: when a
    /// Connect server is configured and a service account token is in
    /// effect, the call drops the two Connect variables so `op` uses the
    /// token.
    Write,
}

/// Whether this process's environment points `op` at a 1Password Connect
/// server: `op` uses one when `OP_CONNECT_HOST` and `OP_CONNECT_TOKEN` are
/// both set, and an empty value counts as unset.
fn connect_server_configured() -> bool {
    connect_server_variables().is_some()
}

/// The values of `OP_CONNECT_HOST` and `OP_CONNECT_TOKEN`, in that order,
/// when both are set and non-empty.
fn connect_server_variables() -> Option<(std::ffi::OsString, std::ffi::OsString)> {
    #[cfg(test)]
    if !CONNECT_ENV_IN_TEST.with(std::cell::Cell::get) {
        return None;
    }
    let value = |key| std::env::var_os(key).filter(|value| !value.is_empty());
    Some((value(OP_CONNECT_HOST_ENV)?, value(OP_CONNECT_TOKEN_ENV)?))
}

#[cfg(test)]
thread_local! {
    /// Tests see the Connect variables only on a thread that set them under
    /// the crate's env lock (the fake-`op` harness). Most tests build
    /// providers without that lock, and must not pick up another test's
    /// values while it holds them.
    static CONNECT_ENV_IN_TEST: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Whether `message` is exactly the diagnostic `op` gives through a 1Password
/// Connect server for an `op item get <item_name> --vault <vault>` that matches
/// no item (op 2.34):
///
/// `[ERROR] <date> <time> could not retrieve item '<vault>/<item_name>': Found 0
/// item(s) in vault "<vault id>" with title "<item_name>"`
///
/// The whole message must be that one line, built from the vault and title
/// that were asked for, with a plain alphanumeric vault id. The title is
/// quoted inside the diagnostic, so matching a phrase anywhere in it would let
/// a title such as `Found 0 item(s) in vault` turn another error (a title
/// shared by two items, say) into absence. Anything else, including a
/// diagnostic `op` might quote differently, is not absence.
fn is_connect_item_not_found(message: &str, vault: &str, item_name: &str) -> bool {
    let mut lines = message.lines().filter(|line| !line.trim().is_empty());
    let (Some(line), None) = (lines.next(), lines.next()) else {
        return false;
    };
    let Some(diagnostic) = op_error_diagnostic(line) else {
        return false;
    };
    diagnostic
        .trim_end()
        .strip_prefix(&format!(
            "could not retrieve item '{vault}/{item_name}': Found 0 item(s) in vault \""
        ))
        .and_then(|rest| rest.strip_suffix(&format!("\" with title \"{item_name}\"")))
        .is_some_and(|vault_id| {
            !vault_id.is_empty() && vault_id.chars().all(|c| c.is_ascii_alphanumeric())
        })
}

#[cfg(test)]
type TestOpCommandOverride =
    dyn Fn(&Command, Option<&str>) -> Result<String> + Send + Sync + 'static;

const SERVICE_ACCOUNT_TOKEN: &str = "service_account_token";
const OP_SERVICE_ACCOUNT_TOKEN_ENV: &str = "OP_SERVICE_ACCOUNT_TOKEN";
/// `op` uses a 1Password Connect server when both of these are set.
const OP_CONNECT_HOST_ENV: &str = "OP_CONNECT_HOST";
const OP_CONNECT_TOKEN_ENV: &str = "OP_CONNECT_TOKEN";

crate::register_provider! {
    struct: OnePasswordProvider,
    config: OnePasswordConfig,
    name: "onepassword",
    description: "OnePassword password manager",
    schemes: ["onepassword", "onepassword+token", "op"],
    examples: ["onepassword://vault", "onepassword://work@Production", "onepassword+token://vault"],
    credential_names: [SERVICE_ACCOUNT_TOKEN],
    preflight: check_auth,
}

impl OnePasswordProvider {
    /// Creates a new OnePasswordProvider with the given configuration.
    ///
    /// # Arguments
    ///
    /// * `config` - The configuration for the provider
    pub fn new(config: OnePasswordConfig) -> Self {
        let op_command = std::env::var("SECRETSPEC_OPCLI_PATH").unwrap_or_else(|_| {
            if is_wsl2() {
                "op.exe".to_string()
            } else {
                "op".to_string()
            }
        });
        Self {
            connect_server: match config.connect {
                ConnectUse::Env => connect_server_configured(),
                ConnectUse::Never => false,
                ConnectUse::Require => true,
            },
            config,
            op_command,
            credentials: ProviderCredentials::new(),
            #[cfg(test)]
            command_override: None,
        }
    }

    /// Whether a non-empty service account token is in effect. An empty one
    /// is no token: `op` falls back to its own authentication.
    fn service_account_token_in_effect(&self) -> bool {
        self.effective_service_account_token()
            .is_some_and(|token| !token.expose_secret().is_empty())
    }

    /// The service account token in effect: the URI-supplied one
    /// (`onepassword+token://`), else an explicitly supplied credential, then
    /// the conventional environment variable. When all are absent, `op` falls
    /// back to its own authentication (desktop app or manual signin) exactly as before.
    fn effective_service_account_token(&self) -> Option<SecretBytes> {
        self.config
            .service_account_token
            .clone()
            .map(SecretBytes::from)
            .or_else(|| {
                credential_or_env(
                    &self.credentials,
                    SERVICE_ACCOUNT_TOKEN,
                    OP_SERVICE_ACCOUNT_TOKEN_ENV,
                )
            })
    }

    /// Executes a OnePassword CLI command with proper error handling.
    ///
    /// This method handles:
    /// - Setting up authentication (account, service token)
    /// - Executing the command
    /// - Parsing error messages for common issues
    /// - Providing helpful error messages for missing CLI
    ///
    /// # Arguments
    ///
    /// * `args` - The command arguments to pass to `op`
    /// * `stdin_data` - Optional data to write to stdin
    ///
    /// # Returns
    ///
    /// * `Result<String>` - The command output or an error
    ///
    /// # Errors
    ///
    /// Returns specific errors for:
    /// - Missing OnePassword CLI installation
    /// - Authentication required
    /// - Command execution failures
    /// - Stdin write failures
    fn execute_op_command(&self, args: &[&str], stdin_data: Option<&str>) -> Result<String> {
        self.execute_op_command_via(OpRoute::Ambient, args, stdin_data)
    }

    /// [`Self::execute_op_command`] for an item creation or edit: see
    /// [`OpRoute::Write`].
    fn execute_op_write_command(&self, args: &[&str], stdin_data: Option<&str>) -> Result<String> {
        self.execute_op_command_via(OpRoute::Write, args, stdin_data)
    }

    fn execute_op_command_via(
        &self,
        route: OpRoute,
        args: &[&str],
        stdin_data: Option<&str>,
    ) -> Result<String> {
        use std::io::Write;
        use std::process::Stdio;

        // Under `connect=require`, everything that could reach the account is
        // refused before an `op` command is even built.
        let require_connect = if self.config.connect == ConnectUse::Require {
            Self::check_connect_only_call(route, args)?;
            Some(connect_server_variables().ok_or_else(|| {
                SecretSpecError::ProviderOperationFailed(CONNECT_REQUIRED_UNSET.to_string())
            })?)
        } else {
            None
        };

        let mut cmd = Command::new(&self.op_command);
        strip_op_session_env(&mut cmd);

        if let Some((host, token)) = require_connect {
            // The call gets exactly the Connect variables checked above, and
            // no service account token, from the configuration, a credential
            // or this process's environment, so `op` cannot fall through to
            // the account.
            cmd.env_remove(OP_SERVICE_ACCOUNT_TOKEN_ENV);
            cmd.env(OP_CONNECT_HOST_ENV, host);
            cmd.env(OP_CONNECT_TOKEN_ENV, token);
        } else {
            // Set service account token if provided. Passing an environment-supplied
            // token explicitly is equivalent to `op` inheriting it.
            if let Some(token) = self.effective_service_account_token() {
                cmd.env(
                    OP_SERVICE_ACCOUNT_TOKEN_ENV,
                    super::credential_env_value(&token)?,
                );
            }

            // `op` refuses to create or edit items through Connect, and the
            // Connect variables take precedence over a service account token, so
            // a write drops them when a token is there to use instead. Under
            // `connect=never` every call drops them.
            let drop_connect = match self.config.connect {
                ConnectUse::Never => true,
                ConnectUse::Env => {
                    route == OpRoute::Write
                        && self.connect_server
                        && self.service_account_token_in_effect()
                }
                // Set its Connect variables above instead.
                ConnectUse::Require => false,
            };
            if drop_connect {
                cmd.env_remove(OP_CONNECT_HOST_ENV);
                cmd.env_remove(OP_CONNECT_TOKEN_ENV);
            }
        }

        // Add account if specified
        if let Some(account) = &self.config.account {
            cmd.arg("--account").arg(account);
        }

        cmd.args(args);

        #[cfg(test)]
        if let Some(command_override) = &self.command_override {
            return command_override(&cmd, stdin_data);
        }

        // Configure stdio based on whether we have stdin data
        if stdin_data.is_some() {
            cmd.stdin(Stdio::piped());
            cmd.stdout(Stdio::piped());
            cmd.stderr(Stdio::piped());
        }

        let output = if let Some(data) = stdin_data {
            // Spawn process and write to stdin
            let mut child = match cmd.spawn() {
                Ok(child) => child,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    return Err(SecretSpecError::ProviderOperationFailed(
                        OP_NOT_INSTALLED_HELP.to_string(),
                    ));
                }
                Err(e) => return Err(e.into()),
            };

            // Write to stdin
            if let Some(mut stdin) = child.stdin.take() {
                stdin.write_all(data.as_bytes())?;
                drop(stdin); // Close stdin
            }

            child.wait_with_output()?
        } else {
            // No stdin data, use output() directly
            match cmd.output() {
                Ok(output) => output,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    return Err(SecretSpecError::ProviderOperationFailed(
                        OP_NOT_INSTALLED_HELP.to_string(),
                    ));
                }
                Err(e) => return Err(e.into()),
            }
        };

        if !output.status.success() {
            let error_msg = String::from_utf8_lossy(&output.stderr);
            if error_msg.contains("not currently signed in")
                || error_msg.contains("no active session")
                || error_msg.contains("could not find session token")
                || error_msg.contains("account is not signed in")
            {
                return Err(SecretSpecError::ProviderOperationFailed(
                    AUTH_REQUIRED_HELP.to_string(),
                ));
            }
            return Err(SecretSpecError::ProviderOperationFailed(
                error_msg.to_string(),
            ));
        }

        String::from_utf8(output.stdout).map_err(|e| {
            SecretSpecError::ProviderOperationFailed(format!(
                "1Password CLI returned non-UTF-8 output: {}",
                crate::error::display_error_chain(&e)
            ))
        })
    }

    /// Under [`ConnectUse::Require`], admits only the reads Connect serves
    /// (`op read`, `op inject` and `op item get`) on [`OpRoute::Ambient`].
    /// Any write, and any account-only command such as `op vault list` or
    /// `op item list`, is refused here, before `op` runs. The refusal names
    /// the subcommand only, never an item, field or value.
    fn check_connect_only_call(route: OpRoute, args: &[&str]) -> Result<()> {
        if route == OpRoute::Write {
            return Err(SecretSpecError::ProviderOperationFailed(
                CONNECT_REQUIRED_READ_ONLY.to_string(),
            ));
        }
        match args {
            ["read", ..] | ["inject", ..] | ["item", "get", ..] => Ok(()),
            _ => {
                let subcommand = match args {
                    ["item" | "vault", action, ..] => format!("{} {action}", args[0]),
                    [first, ..] => (*first).to_string(),
                    [] => String::new(),
                };
                Err(SecretSpecError::ProviderOperationFailed(format!(
                    "connect=require: `op {subcommand}` does not read through 1Password Connect, \
                     so it is refused"
                )))
            }
        }
    }

    /// Checks if the user is authenticated with OnePassword (uncached).
    ///
    /// Uses `op vault list` rather than `op whoami` because the latter only
    /// reports the state of an explicit `op signin` session and reports
    /// `account is not signed in` under desktop-app delegated sessions even
    /// when secret reads via `op item ...` work fine. `op vault list` actually
    /// exercises the access path used for real operations.
    ///
    /// # Returns
    ///
    /// * `Ok(true)` - User is authenticated
    /// * `Ok(false)` - User is not authenticated
    /// * `Err(_)` - Command execution failed
    fn is_authenticated(&self) -> Result<bool> {
        match self.execute_op_command(&["vault", "list", "--format", "json"], None) {
            Ok(_) => Ok(true),
            Err(SecretSpecError::ProviderOperationFailed(msg))
                if msg.contains("authentication required") || msg.contains("no account found") =>
            {
                Ok(false)
            }
            Err(e) => Err(e),
        }
    }

    /// Determines the vault name to use.
    ///
    /// # Returns
    ///
    /// The vault name to use - always returns the configured default_vault or "Private"
    fn get_vault_name(&self) -> String {
        self.config
            .default_vault
            .clone()
            .unwrap_or_else(|| "Private".to_string())
    }

    /// Resolves the vault used by operations without turning a whole-item read
    /// into a field read. Entry identity adds the write field separately.
    fn operation_coordinates(&self, addr: Address<'_>) -> Result<crate::config::NativeAddress> {
        let mut coords = self.resolve_coords(addr)?.into_owned();
        if coords.vault.is_none() {
            coords.vault = Some(self.get_vault_name());
        }
        Ok(coords)
    }

    /// Renders the full `op://` reference string for `op read`.
    ///
    /// Names are rendered decoded (spaces and all): the reference is passed to
    /// `op` as a single process argument, so no URL encoding is involved.
    fn reference_uri(vault: &str, reference: &SecretReference) -> String {
        match &reference.section {
            Some(section) => format!(
                "op://{}/{}/{}/{}",
                vault, reference.item, section, reference.field
            ),
            None => format!("op://{}/{}/{}", vault, reference.item, reference.field),
        }
    }

    /// Reads the pinned reference via `op read` from the given vault.
    ///
    /// Returns `Ok(None)` when the referenced item or field does not exist,
    /// mirroring how the conventional layout reports unprovisioned secrets.
    fn read_reference(
        &self,
        vault: &str,
        reference: &SecretReference,
    ) -> Result<Option<SecretBytes>> {
        if reference_is_op_uri_safe(vault, reference) {
            self.read_reference_uri(&Self::reference_uri(vault, reference))
        } else {
            self.read_field_via_item(vault, reference)
        }
    }

    /// Reads a field through `op item get` for references whose vault, item,
    /// section or field contains characters `op://` cannot express.
    ///
    /// Names travel as separate process arguments, so nothing needs escaping.
    /// The field is matched in the item's JSON by label or id (labels
    /// case-insensitively, like `op read`). Without a section, fields outside
    /// any section win over same-named fields inside one. Returns `Ok(None)`
    /// when the item or field does not exist.
    fn read_field_via_item(
        &self,
        vault: &str,
        reference: &SecretReference,
    ) -> Result<Option<SecretBytes>> {
        let Some(output) = self.read_item_payload(vault, &reference.item)? else {
            return Ok(None);
        };
        let item: OnePasswordItem = serde_json::from_str(&output)?;
        Ok(Self::extract_field(
            &item,
            reference.section.as_deref(),
            &reference.field,
        ))
    }

    fn extract_field(
        item: &OnePasswordItem,
        section: Option<&str>,
        field: &str,
    ) -> Option<SecretBytes> {
        let name_matches = |f: &OnePasswordField| {
            f.id == field
                || f.label
                    .as_deref()
                    .is_some_and(|label| label.eq_ignore_ascii_case(field))
        };
        let in_section = |f: &OnePasswordField, wanted: &str| {
            f.section.as_ref().is_some_and(|s| {
                s.id.as_deref() == Some(wanted)
                    || s.label
                        .as_deref()
                        .is_some_and(|label| label.eq_ignore_ascii_case(wanted))
            })
        };
        let mut matches = item.fields.iter().filter(|f| name_matches(f));
        let found = match section {
            Some(wanted) => matches.find(|f| in_section(f, wanted)),
            None => {
                let all: Vec<_> = matches.collect();
                all.iter()
                    .find(|f| f.section.is_none())
                    .or_else(|| all.first())
                    .copied()
            }
        }?;
        found
            .value
            .as_ref()
            .map(|v| SecretBytes::from_utf8(v.clone()))
    }

    fn read_reference_uri(&self, reference_uri: &str) -> Result<Option<SecretBytes>> {
        match self.execute_op_command(&["read", "--no-newline", reference_uri], None) {
            Ok(output) => Ok(Some(SecretBytes::from_utf8(output))),
            Err(SecretSpecError::ProviderOperationFailed(msg))
                if msg.contains("isn't an item") || msg.contains("doesn't have a field") =>
            {
                Ok(None)
            }
            Err(e) => Err(e),
        }
    }

    /// Resolves unique field references with one textual `op inject` batch.
    ///
    /// A failed inject is classified first: an auth/session or rate-limit
    /// error surfaces immediately ([`inject_error_is_recoverable`]), since
    /// retrying would only repeat the same failure. Any other failure is
    /// treated as recoverable and handed to [`Self::recover_reference_uris`],
    /// which identifies refs whose items are actually missing, retries the
    /// batch once without them, and falls back to bounded concurrent reads for
    /// anything it cannot positively resolve.
    fn read_reference_uris(&self, refs: &[BatchRef]) -> Result<Vec<Option<SecretBytes>>> {
        if refs.is_empty() {
            return Ok(Vec::new());
        }
        if refs.len() == 1 {
            return Ok(vec![self.read_reference_uri(&refs[0].uri)?]);
        }

        let uris: Vec<String> = refs.iter().map(|r| r.uri.clone()).collect();
        let nonce = uuid::Uuid::new_v4().simple().to_string();
        let template = InjectTemplate::new(&uris, &nonce);
        match self.execute_op_command(&["inject"], Some(&template.input)) {
            Ok(output) => template.parse(&output).map(|values| {
                values
                    .into_iter()
                    .map(|value| Some(SecretBytes::from_utf8(value)))
                    .collect()
            }),
            Err(error) => {
                if !inject_error_is_recoverable(&error) {
                    return Err(error);
                }
                self.recover_reference_uris(refs)
            }
        }
    }

    /// Identifies refs whose items are absent from their vault (one
    /// `op item list` per distinct vault), resolves those as missing, and
    /// retries the inject batch once with the remainder. Every path that
    /// cannot positively identify-and-retry lands in the per-secret
    /// fallback, preserving the pre-recovery behavior exactly.
    fn recover_reference_uris(&self, refs: &[BatchRef]) -> Result<Vec<Option<SecretBytes>>> {
        let Some(retained_flags) = self.flag_refs_with_existing_items(refs)? else {
            return self.read_uris_with_fallback(refs);
        };
        if retained_flags.iter().all(|&retained| retained) {
            return self.read_uris_with_fallback(refs);
        }

        let retained: Vec<&BatchRef> = refs
            .iter()
            .zip(&retained_flags)
            .filter_map(|(r, &keep)| keep.then_some(r))
            .collect();

        let retained_values = match retained.len() {
            0 => Vec::new(),
            1 => vec![self.read_reference_uri(&retained[0].uri)?],
            _ => {
                let uris: Vec<String> = retained.iter().map(|r| r.uri.clone()).collect();
                let nonce = uuid::Uuid::new_v4().simple().to_string();
                let template = InjectTemplate::new(&uris, &nonce);
                match self.execute_op_command(&["inject"], Some(&template.input)) {
                    Ok(output) => template
                        .parse(&output)?
                        .into_iter()
                        .map(|value| Some(SecretBytes::from_utf8(value)))
                        .collect(),
                    Err(error) => {
                        if !inject_error_is_recoverable(&error) {
                            return Err(error);
                        }
                        let retained_refs: Vec<BatchRef> =
                            retained.iter().map(|r| (*r).clone()).collect();
                        self.read_uris_with_fallback(&retained_refs)?
                    }
                }
            }
        };

        let mut retained_iter = retained_values.into_iter();
        Ok(retained_flags
            .into_iter()
            .map(|keep| {
                if keep {
                    retained_iter.next().flatten()
                } else {
                    None
                }
            })
            .collect())
    }

    /// The pre-existing bounded per-secret fallback, extracted verbatim.
    fn read_uris_with_fallback(&self, refs: &[BatchRef]) -> Result<Vec<Option<SecretBytes>>> {
        super::map_concurrently(refs, super::get_each_concurrency(), |r| {
            self.read_reference_uri(&r.uri)
        })
        .into_iter()
        .collect()
    }

    /// Returns per-ref "item exists" flags, or `None` when a vault listing
    /// fails for a recoverable reason (caller then treats every ref as retained
    /// via full fallback). Global auth, rate-limit and installation errors are
    /// preserved.
    /// A ref is flagged missing ONLY on a successful listing with no match
    /// by id or case-insensitive title — when in doubt, keep it.
    ///
    /// Lists with `--include-archive`: archived items are absent from the
    /// default listing but still resolvable by `op read`/`inject`, so
    /// omitting the flag would misclassify their refs as missing.
    ///
    /// Through a Connect server, which refuses `op item list`, there is no
    /// listing to consult, so every ref is retained.
    fn flag_refs_with_existing_items(&self, refs: &[BatchRef]) -> Result<Option<Vec<bool>>> {
        use std::collections::{HashMap, HashSet};

        if self.connect_server {
            return Ok(None);
        }

        #[derive(Deserialize)]
        struct ListItem {
            id: String,
            title: String,
        }

        let vaults: HashSet<&str> = refs.iter().map(|r| r.vault.as_str()).collect();
        let mut known: HashMap<&str, (HashSet<String>, HashSet<String>)> = HashMap::new();
        for vault in vaults {
            let output = match self.execute_op_command(
                &[
                    "item",
                    "list",
                    "--vault",
                    vault,
                    "--include-archive",
                    "--format",
                    "json",
                ],
                None,
            ) {
                Ok(output) => output,
                Err(error) if inject_error_is_recoverable(&error) => return Ok(None),
                Err(error) => return Err(error),
            };
            let items: Vec<ListItem> = match serde_json::from_str(&output) {
                Ok(items) => items,
                Err(_) => return Ok(None),
            };
            let mut ids = HashSet::new();
            let mut titles = HashSet::new();
            for entry in items {
                ids.insert(entry.id);
                titles.insert(entry.title.trim().to_lowercase());
            }
            known.insert(vault, (ids, titles));
        }

        Ok(Some(
            refs.iter()
                .map(|r| {
                    let (ids, titles) = &known[r.vault.as_str()];
                    ids.contains(&r.item) || titles.contains(&r.item.trim().to_lowercase())
                })
                .collect(),
        ))
    }

    /// Writes a value to the pinned reference in the given vault through
    /// [`Self::edit_item_field`], so the value never appears on `op`'s
    /// command line.
    ///
    /// The referenced item must already exist: references point at externally
    /// managed items, so the provider never creates one. A missing field (and
    /// a missing section) is added to the item.
    ///
    /// `read` says how the address is read back: a whole-item address is read
    /// like a convention item, and an explicit field through `op read`.
    fn set_reference(
        &self,
        vault: &str,
        reference: &SecretReference,
        value: &SecretBytes,
        read: ReadBack,
    ) -> Result<()> {
        let value = super::require_utf8("onepassword", value)?;
        self.edit_item_field(
            vault,
            &reference.item,
            reference.section.as_deref(),
            &reference.field,
            value,
            read,
        )
    }

    /// Sets one field of an existing item by piping the whole edited item
    /// JSON to `op item edit` on stdin.
    ///
    /// `op item edit` also accepts `[section.]field=value` assignment
    /// arguments, but command arguments are visible to other processes on the
    /// machine while `op` runs, and 1Password's own help directs sensitive
    /// values to a template instead. 1Password's documentation does not define
    /// what a partial template does to fields it leaves out, so this sends the
    /// whole item, following the documented edit procedure: it reads the
    /// current item with `op item get --format json`, changes only the target
    /// field's `value` in a [`serde_json::Value`] (every other key and field
    /// round-trips unchanged), and pipes the whole item back. No field
    /// assignment arguments are passed, since those would override the
    /// template. The edit addresses the item by the `id` in the fetched JSON,
    /// so a title shared by several items cannot make the write ambiguous.
    ///
    /// Requires `op` 2.23.0 or later, the first release in which `op item
    /// edit` reads an item piped on stdin; earlier releases ignored piped JSON
    /// and reported success without changing the value. Use 2.27.0 or later,
    /// which stopped silently succeeding when piped input is not handled.
    /// The version is not checked at run time.
    ///
    /// Costs: every write performs one extra `op item get`. JSON templates do
    /// not support passkeys, so, per `op item edit --help`, an item's passkey
    /// is overwritten by a template edit; do not point writes at an item that
    /// holds a passkey.
    ///
    /// See [`set_item_field_value`] for how `[section.]field` selects a field
    /// (ids exactly, labels ignoring case as `op` does; without a section,
    /// top-level fields first, then fields in any section) and what is
    /// appended when it is missing. An item holding a field in a section its
    /// `sections` list does not declare is refused before any edit, because
    /// `op` silently drops such a field from a piped edit; the edited item is
    /// checked the same way before it is piped. The value is never placed in
    /// an argument, an environment variable, or an error message, and errors
    /// never quote the item JSON, which holds the item's other secrets.
    ///
    /// Both the fetch and the edit take [`OpRoute::Write`], so the item is
    /// read and replaced through the same authentication.
    fn edit_item_field(
        &self,
        vault: &str,
        item: &str,
        section: Option<&str>,
        field: &str,
        value: &str,
        read: ReadBack,
    ) -> Result<()> {
        let output = self.execute_op_write_command(
            &["item", "get", item, "--vault", vault, "--format", "json"],
            None,
        )?;
        // The parse error is dropped rather than chained: serde's messages
        // can quote fragments of the input, and this input is the whole item
        // with every one of its secret values.
        let mut item_json: serde_json::Value = serde_json::from_str(&output).map_err(|_| {
            SecretSpecError::ProviderOperationFailed(format!(
                "1Password CLI returned malformed JSON for item '{item}'"
            ))
        })?;
        let item_id = item_json
            .get("id")
            .and_then(serde_json::Value::as_str)
            .filter(|id| !id.is_empty())
            .ok_or_else(|| {
                SecretSpecError::ProviderOperationFailed(format!(
                    "1Password CLI returned item '{item}' without an id"
                ))
            })?
            .to_string();
        if read == ReadBack::Convention {
            ensure_value_read_and_write_agree(&item_json, item)?;
        }
        set_item_field_value(&mut item_json, item, section, field, value)?;
        // The edited item must satisfy the same invariant as the fetched one,
        // whatever path built it.
        ensure_field_sections_declared(&item_json, item)?;
        let edited = item_json.to_string();
        self.execute_op_write_command(
            &["item", "edit", &item_id, "--vault", vault],
            Some(&edited),
        )?;
        Ok(())
    }

    /// Builds the internal reference a native address's coordinates describe,
    /// resolving the vault (the address's `vault` overrides the store's
    /// default) and rejecting coordinate combinations 1Password cannot honor.
    /// Without a `field`, the address names a whole item, read like a
    /// convention secret and written through its `value` field.
    ///
    /// Takes coordinates already resolved (and therefore validated) by
    /// [`Provider::resolve_coords`].
    fn native_reference(
        &self,
        native: &crate::config::NativeAddress,
    ) -> Result<(String, Option<SecretReference>)> {
        let vault = native
            .vault
            .clone()
            .unwrap_or_else(|| self.get_vault_name());
        let reference = match &native.field {
            Some(field) => Some(SecretReference {
                item: native.item.clone(),
                section: native.section.clone(),
                field: field.clone(),
            }),
            None => {
                if native.section.is_some() {
                    return Err(SecretSpecError::ProviderOperationFailed(
                        "onepassword references with a `section` also need a `field`".to_string(),
                    ));
                }
                None
            }
        };
        Ok((vault, reference))
    }

    /// Reads a whole item by title (or ID) from a vault and extracts its value:
    /// the field labeled "value" first, then password/concealed fields. Shared
    /// by convention reads and whole-item native addresses.
    fn read_item(&self, vault: &str, item_name: &str) -> Result<Option<SecretBytes>> {
        match self.read_item_payload(vault, item_name)? {
            Some(output) => self.extract_value_from_item(&output),
            None => Ok(None),
        }
    }

    /// Fetches one item as JSON.
    ///
    /// If multiple items share the title, falls back to ID-based lookup for
    /// the first match.
    ///
    /// Through a Connect server only [`is_connect_item_not_found`] means
    /// absence, and every other error is returned unchanged: a shared title,
    /// which `op` reports there as "Found 2 item(s)", included. The fallback
    /// never runs there, since its listing is refused.
    fn read_item_payload(&self, vault: &str, item_name: &str) -> Result<Option<String>> {
        let args = vec![
            "item", "get", item_name, "--vault", vault, "--format", "json",
        ];

        match self.execute_op_command(&args, None) {
            Ok(output) => Ok(Some(output)),
            Err(SecretSpecError::ProviderOperationFailed(msg)) if self.connect_server => {
                if is_connect_item_not_found(&msg, vault, item_name) {
                    Ok(None)
                } else {
                    Err(SecretSpecError::ProviderOperationFailed(msg))
                }
            }
            Err(SecretSpecError::ProviderOperationFailed(msg)) if msg.contains("isn't an item") => {
                Ok(None)
            }
            Err(SecretSpecError::ProviderOperationFailed(msg))
                if msg.contains("More than one item") =>
            {
                // Multiple items with same title - fall back to ID-based lookup
                if let Some(item_id) = self.find_item_id(item_name, vault, OpRoute::Ambient)? {
                    let args = vec![
                        "item", "get", &item_id, "--vault", vault, "--format", "json",
                    ];
                    self.execute_op_command(&args, None).map(Some)
                } else {
                    Ok(None)
                }
            }
            Err(e) => Err(e),
        }
    }

    /// Finds an item by title in the vault and returns its ID.
    ///
    /// Uses `op item list` to search for items, which is more reliable than
    /// `op item get` for existence checking because it doesn't fail when
    /// an item exists but has no extractable value.
    ///
    /// # Arguments
    ///
    /// * `item_name` - The item title to search for
    /// * `vault` - The vault to search in
    /// * `route` - [`OpRoute::Write`] when the search precedes a write, so it
    ///   runs where the write will
    ///
    /// # Returns
    ///
    /// * `Ok(Some(id))` - Item found, returns its ID
    /// * `Ok(None)` - Item not found
    /// * `Err(_)` - Search failed
    fn find_item_id(&self, item_name: &str, vault: &str, route: OpRoute) -> Result<Option<String>> {
        let args = vec!["item", "list", "--vault", vault, "--format", "json"];

        let output = self.execute_op_command_via(route, &args, None)?;

        #[derive(Deserialize)]
        struct ListItem {
            id: String,
            title: String,
        }

        let items: Vec<ListItem> = serde_json::from_str(&output).unwrap_or_default();

        Ok(items
            .into_iter()
            .find(|item| item.title == item_name)
            .map(|item| item.id))
    }

    /// Formats the item name for storage in OnePassword.
    ///
    /// Creates a hierarchical name using the folder_prefix format string.
    /// Supports placeholders: {project}, {profile}, and {key}.
    /// Defaults to "secretspec/{project}/{profile}/{key}" if not configured.
    ///
    /// # Arguments
    ///
    /// * `project` - The project name
    /// * `key` - The secret key
    /// * `profile` - The profile name
    ///
    /// # Returns
    ///
    /// A formatted string based on the configured pattern
    fn format_item_name(&self, project: &str, key: &str, profile: &str) -> String {
        let format_string = self
            .config
            .folder_prefix
            .as_deref()
            .unwrap_or("secretspec/{project}/{profile}/{key}");

        format_string
            .replace("{project}", project)
            .replace("{profile}", profile)
            .replace("{key}", key)
    }

    /// Creates a template for a new OnePassword item.
    ///
    /// This template is serialized to JSON and used with `op item create`.
    /// The item is created as a Secure Note with structured fields.
    ///
    /// # Arguments
    ///
    /// * `project` - The project name
    /// * `key` - The secret key
    /// * `value` - The secret value
    /// * `profile` - The profile name
    ///
    /// # Returns
    ///
    /// A OnePasswordItemTemplate ready for serialization
    fn create_item_template(
        &self,
        project: &str,
        key: &str,
        value: &SecretBytes,
        profile: &str,
    ) -> Result<OnePasswordItemTemplate> {
        Ok(OnePasswordItemTemplate {
            title: self.format_item_name(project, key, profile),
            category: "SECURE_NOTE".to_string(),
            fields: vec![
                OnePasswordFieldTemplate {
                    label: "project".to_string(),
                    field_type: "STRING".to_string(),
                    value: project.to_string(),
                },
                OnePasswordFieldTemplate {
                    label: "key".to_string(),
                    field_type: "STRING".to_string(),
                    value: key.to_string(),
                },
                OnePasswordFieldTemplate {
                    label: "value".to_string(),
                    field_type: "CONCEALED".to_string(),
                    value: super::require_utf8("onepassword", value)?.to_string(),
                },
            ],
            tags: vec!["automated".to_string(), project.to_string()],
        })
    }

    /// Extracts the secret value from a OnePassword item JSON.
    ///
    /// Looks for a field labeled "value" first, then falls back to
    /// password or concealed fields.
    fn extract_value_from_item(&self, output: &str) -> Result<Option<SecretBytes>> {
        let item: OnePasswordItem = serde_json::from_str(output)?;
        Ok(Self::extract_value(&item))
    }

    fn extract_value(item: &OnePasswordItem) -> Option<SecretBytes> {
        // Look for the "value" field
        for field in &item.fields {
            if field.label.as_deref() == Some("value") {
                return field
                    .value
                    .as_ref()
                    .map(|v| SecretBytes::from_utf8(v.clone()));
            }
        }

        // Fallback: look for password field or first concealed field
        for field in &item.fields {
            if field.field_type == "CONCEALED" || field.id == "password" {
                return field
                    .value
                    .as_ref()
                    .map(|v| SecretBytes::from_utf8(v.clone()));
            }
        }

        None
    }
}

/// Whether `wanted` names the object with this `id` or `label`. Ids are
/// compared exactly. Labels are compared case-insensitively, as `op` 2.34.0
/// was observed to do for field labels: its `casefield=<v>` assignment edited
/// the field labelled `CaseField` rather than adding a field. Both sides are
/// lowercased with [`str::to_lowercase`] (Unicode's locale-independent
/// lowercase mapping, not full case folding).
fn names(id: Option<&str>, label: Option<&str>, wanted: &str) -> bool {
    id == Some(wanted) || label.is_some_and(|label| label.to_lowercase() == wanted.to_lowercase())
}

/// The outcome of looking a name up among an item's fields or sections.
enum Lookup {
    Found(usize),
    Missing,
    /// This many entries match.
    Ambiguous(usize),
}

/// Finds the single entry `matches` accepts.
fn lookup_unique<T>(entries: &[T], matches: impl Fn(&T) -> bool) -> Lookup {
    let mut found = entries
        .iter()
        .enumerate()
        .filter(|(_, entry)| matches(entry))
        .map(|(index, _)| index);
    match (found.next(), found.count()) {
        (None, _) => Lookup::Missing,
        (Some(index), 0) => Lookup::Found(index),
        (Some(_), others) => Lookup::Ambiguous(others + 1),
    }
}

fn json_str<'a>(value: &'a serde_json::Value, key: &str) -> Option<&'a str> {
    value.get(key).and_then(serde_json::Value::as_str)
}

/// Error for item JSON that lacks the shape `op item get` documents. It never
/// quotes the JSON: the item carries every one of its secret values.
fn malformed_item_json(item_name: &str) -> SecretSpecError {
    SecretSpecError::ProviderOperationFailed(format!(
        "1Password CLI returned item '{item_name}' in an unexpected JSON shape"
    ))
}

/// Takes the array stored under `key` in an item object, inserting an empty
/// one when the key is absent or null.
fn json_array_mut<'a>(
    object: &'a mut serde_json::Map<String, serde_json::Value>,
    key: &str,
    item_name: &str,
) -> Result<&'a mut Vec<serde_json::Value>> {
    let entry = object
        .entry(key)
        .or_insert_with(|| serde_json::Value::Array(Vec::new()));
    if entry.is_null() {
        *entry = serde_json::Value::Array(Vec::new());
    }
    entry
        .as_array_mut()
        .ok_or_else(|| malformed_item_json(item_name))
}

/// Refuses an item that `op item edit` would silently lose a field from.
///
/// `op` 2.34.0 accepted a piped edit (exit 0) whose field carried the
/// section `{"id": "add more"}`, which the item's `sections` array did not
/// declare, and then did not store that field. Only that section id was
/// observed; the same loss is assumed for any other undeclared id, and for a
/// section with no id, since `op` could not attach the field to either. Such
/// an item cannot be piped back safely, so any field whose `section` object
/// has an undeclared id, or no id at all, is an error naming the item and
/// that section id. Whether `op item get` itself ever returns a real item in
/// this shape (an app-added custom field whose `add more` section is not
/// declared) is untested; if it does, writes to that item are refused. The error
/// never names a field value. A `section` that is absent, null, or not an
/// object is treated as no section, as field selection treats it.
fn ensure_field_sections_declared(item: &serde_json::Value, item_name: &str) -> Result<()> {
    use serde_json::Value;

    let declared: Vec<&str> = match item.get("sections") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(sections)) => sections.iter().filter_map(|s| json_str(s, "id")).collect(),
        Some(_) => return Err(malformed_item_json(item_name)),
    };
    let fields = match item.get("fields") {
        None | Some(Value::Null) => return Ok(()),
        Some(Value::Array(fields)) => fields,
        Some(_) => return Err(malformed_item_json(item_name)),
    };
    for field in fields {
        let Some(section) = field.get("section").filter(|s| s.is_object()) else {
            continue;
        };
        let place = match json_str(section, "id") {
            Some(id) if declared.contains(&id) => continue,
            Some(id) => format!("section '{id}'"),
            None => "a section without an id".to_string(),
        };
        return Err(SecretSpecError::ProviderOperationFailed(format!(
            "1Password item '{item_name}' has a field in {place} that its `sections` \
             list does not declare; 1Password silently drops such a field from a piped \
             edit, so the write refuses and nothing is edited"
        )));
    }
    Ok(())
}

/// How a written field is read back, which decides whether a write must
/// first agree with the convention read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReadBack {
    /// Read like a convention item ([`OnePasswordProvider::extract_value`]):
    /// a convention key, or a native address naming a whole item.
    Convention,
    /// Read through `op read` at the field the address names.
    Field,
}

/// Refuses a `value` write that would land in a different field than the one
/// a convention read returns, before anything is edited.
///
/// A convention read ([`OnePasswordProvider::extract_value`]) takes the first
/// field labelled exactly `value`, in any section, else the first concealed
/// field or the field with id `password`. A write of `value` without a section
/// ([`set_item_field_value`]) prefers a top-level match and compares labels
/// ignoring case. On an item that has, say, a sectioned `value` field before a
/// top-level one, the write would change the second while the next read still
/// returned the first, so a write that succeeded would not be read back. Such
/// an item is refused rather than edited. A write that appends a new `value`
/// field is always read back, since the read then finds that field first by
/// its exact label, and an item with no matching field at all is unaffected.
fn ensure_value_read_and_write_agree(item: &serde_json::Value, item_name: &str) -> Result<()> {
    use serde_json::Value;

    let Some(fields) = item.get("fields").and_then(Value::as_array) else {
        return Ok(());
    };
    let read = fields
        .iter()
        .position(|entry| json_str(entry, "label") == Some("value"))
        .or_else(|| {
            fields.iter().position(|entry| {
                json_str(entry, "type") == Some("CONCEALED")
                    || json_str(entry, "id") == Some("password")
            })
        });
    let named = |entry: &Value| names(json_str(entry, "id"), json_str(entry, "label"), "value");
    let written = match lookup_unique(fields, |entry| {
        named(entry) && !entry.get("section").is_some_and(Value::is_object)
    }) {
        Lookup::Missing => lookup_unique(fields, named),
        top_level => top_level,
    };
    match (read, written) {
        (Some(read), Lookup::Found(written)) if read != written => {
            Err(SecretSpecError::ProviderOperationFailed(format!(
                "1Password item '{item_name}' would be read from field {read} but written to \
                 field {written}, so a write could not be read back; the write refuses and \
                 nothing is edited"
            )))
        }
        _ => Ok(()),
    }
}

/// Sets `[section.]field` to `value` inside an item as `op item get --format
/// json` returns it, changing nothing else, so the result can be piped back
/// through `op item edit`.
///
/// Before anything changes, the item is refused if any field sits in a
/// section the item does not declare; see [`ensure_field_sections_declared`].
///
/// Selection follows `op`'s `[section.]field` naming. A field matches when
/// its id equals `field` exactly or its label equals `field` ignoring case,
/// as [`names`] describes; `op` 2.34.0 matched a field label that differed
/// only in case. With a `section`, the field must also sit in a section whose
/// id equals it exactly or whose label equals it ignoring case; the field's
/// own `section` object is consulted first, then the item's `sections` array
/// for a label the field omits. Section labels are matched without case for
/// consistency with field labels; `op`'s own section-label matching was not
/// observed. Without a `section`, selection runs in two tiers:
/// first among fields with no `section` object (built-in and top-level
/// fields), which is what `op`'s `field=value` assignment addresses; then,
/// only when that tier finds nothing, among fields in any section, so a
/// sectioned field that the `op read` path reads without a section is written
/// too. Several matches within the tier that decides, including labels that
/// differ only in case, are an error rather than a guess, and nothing is
/// edited.
///
/// A missing field is appended with type `STRING` (the type
/// [`OnePasswordProvider::create_item_template`] gives the convention `value`
/// field) and no id, which `op` assigns. When the named section is also
/// missing, a section with a fresh id and the given label is appended to
/// `sections` and the new field refers to it. When the named section is
/// declared without an id, the write is refused before anything changes: the
/// new field could name that section only by label, the shape
/// [`ensure_field_sections_declared`] refuses. An existing field keeps its
/// type, id, section, and every other key; only its `value` changes.
fn set_item_field_value(
    item: &mut serde_json::Value,
    item_name: &str,
    section: Option<&str>,
    field: &str,
    value: &str,
) -> Result<()> {
    use serde_json::{Map, Value};

    ensure_field_sections_declared(item, item_name)?;
    let object = item
        .as_object_mut()
        .ok_or_else(|| malformed_item_json(item_name))?;

    // (id, label) of every declared section, for fields whose `section`
    // object carries only an id.
    let sections: Vec<(Option<String>, Option<String>)> = match object.get("sections") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(sections)) => sections
            .iter()
            .map(|s| {
                (
                    json_str(s, "id").map(str::to_string),
                    json_str(s, "label").map(str::to_string),
                )
            })
            .collect(),
        Some(_) => return Err(malformed_item_json(item_name)),
    };
    let section_names = |entry: &Value| -> (Option<String>, Option<String>) {
        let id = json_str(entry, "id").map(str::to_string);
        let label = json_str(entry, "label").map(str::to_string).or_else(|| {
            sections
                .iter()
                .find(|(section_id, _)| section_id.is_some() && *section_id == id)
                .and_then(|(_, label)| label.clone())
        });
        (id, label)
    };
    let target = match section {
        Some(section) => format!("field '{field}' in section '{section}'"),
        None => format!("field '{field}'"),
    };
    let ambiguous = |count: usize, what: &str| {
        SecretSpecError::ProviderOperationFailed(format!(
            "1Password item '{item_name}' has {count} {what} matching {target}, \
             so the write cannot choose one"
        ))
    };

    let fields = json_array_mut(object, "fields", item_name)?;
    let named = |entry: &Value| names(json_str(entry, "id"), json_str(entry, "label"), field);
    let field_lookup = match section {
        Some(wanted) => lookup_unique(fields, |entry| {
            named(entry)
                && entry.get("section").is_some_and(|field_section| {
                    let (id, label) = section_names(field_section);
                    names(id.as_deref(), label.as_deref(), wanted)
                })
        }),
        // Top-level fields first, as `op`'s assignment syntax addresses them;
        // then any section, as `op read` does.
        None => match lookup_unique(fields, |entry| {
            named(entry) && !entry.get("section").is_some_and(Value::is_object)
        }) {
            Lookup::Missing => lookup_unique(fields, named),
            top_level => top_level,
        },
    };
    match field_lookup {
        Lookup::Found(index) => {
            fields[index]
                .as_object_mut()
                .ok_or_else(|| malformed_item_json(item_name))?
                .insert("value".to_string(), Value::String(value.to_string()));
            return Ok(());
        }
        Lookup::Ambiguous(count) => return Err(ambiguous(count, "fields")),
        Lookup::Missing => {}
    }

    let mut new_field = Map::new();
    if let Some(wanted) = section {
        let (id, label) = match lookup_unique(&sections, |(id, label)| {
            names(id.as_deref(), label.as_deref(), wanted)
        }) {
            Lookup::Found(index) => match &sections[index] {
                (None, label) => {
                    let label = label.as_deref().unwrap_or(wanted);
                    return Err(SecretSpecError::ProviderOperationFailed(format!(
                        "1Password item '{item_name}' declares section '{label}' without an \
                         id, so a new field cannot refer to it; 1Password silently drops \
                         such a field from a piped edit, so the write refuses and nothing \
                         is edited"
                    )));
                }
                declared => declared.clone(),
            },
            Lookup::Ambiguous(count) => return Err(ambiguous(count, "sections")),
            Lookup::Missing => {
                let id = uuid::Uuid::new_v4().simple().to_string();
                let mut new_section = Map::new();
                new_section.insert("id".to_string(), Value::String(id.clone()));
                new_section.insert("label".to_string(), Value::String(wanted.to_string()));
                json_array_mut(object, "sections", item_name)?.push(Value::Object(new_section));
                (Some(id), Some(wanted.to_string()))
            }
        };
        let mut section_ref = Map::new();
        if let Some(id) = id {
            section_ref.insert("id".to_string(), Value::String(id));
        }
        if let Some(label) = label {
            section_ref.insert("label".to_string(), Value::String(label));
        }
        new_field.insert("section".to_string(), Value::Object(section_ref));
    }
    new_field.insert("type".to_string(), Value::String("STRING".to_string()));
    new_field.insert("label".to_string(), Value::String(field.to_string()));
    new_field.insert("value".to_string(), Value::String(value.to_string()));
    json_array_mut(object, "fields", item_name)?.push(Value::Object(new_field));
    Ok(())
}

/// Diagnostic prefixes from `op` that indicate the CLI cannot serve ANY
/// request (authentication/session/account problems). Matching is
/// case-insensitive, after the `[ERROR]` log prefix and optional timestamp. A
/// batch failure matching one of these must surface immediately: retrying or
/// fanning out per-secret reads would repeat the same failure N times, slowly.
const AUTH_ERROR_PATTERNS: &[&str] = &[
    // Verbatim fragments pinned in the Findings Log (Task 1, live `op` 2.35.0 probes).
    // execute_op_command's canned AUTH_REQUIRED_HELP is matched exactly below;
    // the pattern also recognizes the equivalent structured `op` diagnostic.
    "authentication required",
    "authorization prompt",
    "error initializing client",
];

/// Diagnostic prefixes from `op` reporting that the account's request budget is
/// exhausted, matched like [`AUTH_ERROR_PATTERNS`]. Every further request fails
/// the same way until the limit resets, so a batch failure matching one of these
/// must also surface immediately: recovery and per-secret reads would only spend
/// more requests. Observed from `op` with a rate-limited service account token:
/// `[ERROR] 2026/09/26 17:16:43 Too many requests. Your client has been
/// rate-limited. Try again in 55 seconds`.
const RATE_LIMIT_PATTERNS: &[&str] = &["too many requests"];

fn inject_error_is_recoverable(error: &SecretSpecError) -> bool {
    let SecretSpecError::ProviderOperationFailed(message) = error else {
        return true;
    };

    if message == OP_NOT_INSTALLED_HELP || message == AUTH_REQUIRED_HELP {
        return false;
    }

    !message.lines().any(|line| {
        let Some(diagnostic) = op_error_diagnostic(line) else {
            return false;
        };
        let diagnostic = diagnostic.to_ascii_lowercase();
        AUTH_ERROR_PATTERNS
            .iter()
            .chain(RATE_LIMIT_PATTERNS)
            .any(|pattern| diagnostic.starts_with(pattern))
    })
}

/// Extracts the start of an `op` structured diagnostic without scanning its payload,
/// which may contain user-controlled vault, item, section, or field names.
fn op_error_diagnostic(line: &str) -> Option<&str> {
    let line = line.trim_start();
    let diagnostic = line.strip_prefix("[ERROR]")?.trim_start();

    let mut parts = diagnostic.splitn(3, char::is_whitespace);
    let Some(date) = parts.next() else {
        return Some(diagnostic);
    };
    let Some(time) = parts.next() else {
        return Some(diagnostic);
    };
    let Some(message) = parts.next() else {
        return Some(diagnostic);
    };

    let is_date = date.split('/').count() == 3
        && date.split('/').all(|component| {
            !component.is_empty() && component.chars().all(|c| c.is_ascii_digit())
        });
    let is_time = time.split(':').count() == 3
        && time.split(':').all(|component| {
            !component.is_empty() && component.chars().all(|c| c.is_ascii_digit())
        });

    if is_date && is_time {
        Some(message.trim_start())
    } else {
        Some(diagnostic)
    }
}

impl OnePasswordProvider {
    /// Checks that the user is authenticated with OnePassword.
    /// Called by the preflight guard before any provider operations, which
    /// dedupes the probe across instances via [`Provider::auth_scope_key`].
    ///
    /// Skipped when a service account token is in effect: such a token cannot
    /// be signed out, and the real operation that follows reports a bad token
    /// with `op`'s own error. The probe would otherwise add an `op vault list`
    /// request to every process, counted against the account's 1Password
    /// request budget like any read.
    ///
    /// Also skipped when `op` will use a 1Password Connect server, as it does
    /// when `OP_CONNECT_HOST` and `OP_CONNECT_TOKEN` are both set (they take
    /// precedence over a service account token). `op vault list` is not
    /// supported through Connect, so the probe would fail every fetch, and the
    /// real operation reports a bad Connect token with `op`'s own error. See
    /// [`OnePasswordProvider::connect_server`] for where that is decided.
    pub(crate) fn check_auth(&self) -> Result<()> {
        if self.service_account_token_in_effect() || self.connect_server {
            return Ok(());
        }
        match self.is_authenticated() {
            Ok(true) => Ok(()),
            Ok(false) => Err(SecretSpecError::ProviderOperationFailed(
                AUTH_REQUIRED_HELP.to_string(),
            )),
            Err(e) => Err(e),
        }
    }
}

impl Provider for OnePasswordProvider {
    /// Convention items are titled by the folder-prefix format string,
    /// `secretspec/{project}/{profile}/{key}` by default, in the store's
    /// default vault, and read like whole-item references: the `value` field
    /// first, then password/concealed fields.
    fn convention_address(
        &self,
        project: &str,
        profile: &str,
        key: &str,
    ) -> Result<crate::config::NativeAddress> {
        Ok(crate::config::NativeAddress {
            item: self.format_item_name(project, key, profile),
            vault: Some(self.get_vault_name()),
            ..Default::default()
        })
    }

    /// `vault` overrides the store's default vault, `section`/`field` address a
    /// component within the item. 1Password items are not versioned.
    fn supported_coords(&self) -> &'static [&'static str] {
        &["field", "vault", "section"]
    }

    fn configured_entry_coordinates<'a>(
        &self,
        addr: Address<'a>,
    ) -> Result<std::borrow::Cow<'a, crate::config::NativeAddress>> {
        let mut coords = self.operation_coordinates(addr)?;
        if coords.field.is_none() && coords.section.is_none() {
            coords.field = Some("value".to_string());
        }
        Ok(std::borrow::Cow::Owned(coords))
    }

    fn with_credentials(&mut self, credentials: ProviderCredentials) {
        // Stored, not folded into the config: the token is resolved where it is
        // consumed (`execute_op_command`, `auth_scope_key`), and `uri()` keeps
        // reporting the scheme the user actually configured rather than
        // flipping to `onepassword+token://`.
        self.credentials = credentials;
    }

    fn name(&self) -> &str {
        Self::PROVIDER_NAME
    }

    /// Auth state is per account/token, `op` binary and Connect use, not per
    /// provider instance, so the preflight probe is shared across instances
    /// with the same identity. Pinned secret references produce one instance per
    /// referenced secret; without this, N references would run N identical
    /// `op vault list` round-trips.
    fn auth_scope_key(&self) -> Option<String> {
        // The token actually in effect, so two instances supplied with
        // different tokens never share a preflight probe. Hashed rather than
        // embedded: the scope key lives in a process-lifetime cache, and a
        // sourced token is kept as a `SecretBytes` precisely so its
        // plaintext never sits in long-lived memory.
        use std::hash::{Hash, Hasher};
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        self.effective_service_account_token()
            .as_ref()
            .map(SecretBytes::expose_secret)
            .hash(&mut hasher);
        let token_scope = hasher.finish();
        Some(format!(
            "{:?}",
            (
                &self.config.account,
                token_scope,
                &self.op_command,
                self.connect_server
            )
        ))
    }

    fn uri(&self) -> String {
        // Reconstruct the URI from the config
        // Format: onepassword://[account@]vault or onepassword+token://vault

        let scheme = if self.config.service_account_token.is_some() {
            "onepassword+token"
        } else {
            "onepassword"
        };

        let mut uri = format!("{}://", scheme);

        // A configured service account token (from a provider credential or the
        // environment) selects the scheme but is never written into the URI.
        if self.config.service_account_token.is_some() {
            // Just indicate token auth is being used without exposing the token
            if let Some(ref vault) = self.config.default_vault {
                uri.push_str(&ProviderUrl::encode(vault));
            }
        } else {
            // Regular auth: account@vault format
            if let Some(ref account) = self.config.account {
                uri.push_str(&ProviderUrl::encode(account));
                uri.push('@');
            }

            if let Some(ref vault) = self.config.default_vault {
                uri.push_str(&ProviderUrl::encode(vault));
            }
        }

        if let Some(query) = self.config.connect.query() {
            uri.push_str(query);
        }

        uri
    }

    /// The vault is part of the resolved entry coordinates, not the account
    /// container identity. Omitting it here lets an explicit `ref.vault`
    /// override two aliases with different URI defaults.
    fn entry_container_identity(&self) -> String {
        match &self.config.account {
            Some(account) => format!("onepassword://{}@", ProviderUrl::encode(account)),
            None => "onepassword://".to_string(),
        }
    }

    /// A `connect=require` provider reads only through 1Password Connect and
    /// refuses every write; any other accepts writes at every address.
    fn check_writable(&self, addr: Address<'_>) -> Result<()> {
        let _ = addr;
        if self.config.connect == ConnectUse::Require {
            return Err(SecretSpecError::ProviderOperationFailed(
                CONNECT_REQUIRED_READ_ONLY.to_string(),
            ));
        }
        Ok(())
    }

    /// Retrieves a secret from OnePassword.
    ///
    /// If multiple items exist with the same title, falls back to ID-based
    /// lookup to retrieve the first matching item.
    ///
    /// # Returns
    ///
    /// * `Ok(Some(value))` - The secret value if found
    /// * `Ok(None)` - No secret found at the address
    /// * `Err(_)` - Authentication or retrieval error
    fn get(&self, addr: Address<'_>) -> Result<Option<SecretBytes>> {
        let coords = self.operation_coordinates(addr)?;
        let (vault, reference) = self.native_reference(&coords)?;
        match reference {
            // A field-addressed reference goes through `op read`.
            Some(reference) => self.read_reference(&vault, &reference),
            // A whole-item address (every convention secret, and field-less
            // refs) reads via the value/password field extraction of
            // `op item get`.
            None => self.read_item(&vault, &coords.item),
        }
    }

    /// Stores or updates a secret in OnePassword.
    ///
    /// If an item with the same title exists, it updates the "value" field.
    /// Otherwise, it creates a new Secure Note item with the secret data.
    ///
    /// # Arguments
    ///
    /// * `project` - The project name
    /// * `key` - The secret key
    /// * `value` - The secret value to store
    /// * `profile` - The profile to use for vault selection
    ///
    /// # Returns
    ///
    /// * `Ok(())` - Secret stored successfully
    /// * `Err(_)` - Storage or authentication error
    ///
    /// # Errors
    ///
    /// - Authentication required if not signed in
    /// - Item creation/update failures
    /// - Temporary file creation errors
    fn set(&self, addr: Address<'_>, value: &SecretBytes) -> Result<()> {
        self.check_writable(addr)?;
        let (project, profile, key) = match addr {
            Address::Native(native) => {
                let coords = self.entry_coordinates(addr)?;
                let (vault, reference) = self.native_reference(&coords)?;
                // Writes through a native address go to the existing item in
                // place (a missing field is added, but an item is never
                // created): a whole-item address writes its `value` field, the
                // same field convention reads extract first.
                let (reference, read) = match reference {
                    Some(reference) => (reference, ReadBack::Field),
                    None => (
                        SecretReference {
                            item: native.item.clone(),
                            section: None,
                            field: "value".to_string(),
                        },
                        ReadBack::Convention,
                    ),
                };
                return self.set_reference(&vault, &reference, value, read);
            }
            Address::Convention {
                project,
                profile,
                key,
            } => (project, profile, key),
        };
        let vault = self.get_vault_name();
        let item_name = self.format_item_name(project, key, profile);

        // Check if item exists by listing items (more reliable than get which requires
        // a readable value). This prevents creating duplicates when an item exists
        // but has no extractable value field. Every call of a write takes
        // [`OpRoute::Write`], the listing included: Connect refuses it too.
        if let Some(item_id) = self.find_item_id(&item_name, &vault, OpRoute::Write)? {
            // Item exists, update it by ID to avoid "more than one item"
            // ambiguity. The value travels on stdin inside the edited item
            // JSON, never as an argument.
            let value = super::require_utf8("onepassword", value)?;
            self.edit_item_field(&vault, &item_id, None, "value", value, ReadBack::Convention)?;
        } else {
            // Item doesn't exist, create it
            let template = self.create_item_template(project, key, value, profile)?;
            let template_json = serde_json::to_string(&template)?;

            let args = vec!["item", "create", "--vault", &vault, "-"];

            self.execute_op_write_command(&args, Some(&template_json))?;
        }

        Ok(())
    }

    /// Retrieves multiple secrets from OnePassword in a single batch operation.
    ///
    /// Whole-item addresses (every convention secret, and field-less refs)
    /// are served from one item listing plus one batched `op item get` call per
    /// vault, or through a Connect server one `op item get` per title.
    /// Multiple field-addressed refs use one `op inject` call, with
    /// individual reads only as a correctness fallback.
    fn get_many(&self, requests: &[(&str, Address<'_>)]) -> Result<HashMap<String, SecretBytes>> {
        if requests.is_empty() {
            return Ok(HashMap::new());
        }

        // Whole-item requests as (request name, item title), grouped by vault.
        let mut whole_items: HashMap<String, Vec<(String, String)>> = HashMap::new();
        // Field references retain first-seen order while the index deduplicates
        // identical physical addresses and records every request name to fan out.
        let mut field_ref_indices: HashMap<String, usize> = HashMap::new();
        let mut field_refs: Vec<(BatchRef, Vec<String>)> = Vec::new();
        // References with names `op://` cannot express are resolved through
        // `op item get` instead of the inject batch.
        type LookupKey = (String, String, Option<String>, String);
        let mut lookup_indices: HashMap<LookupKey, usize> = HashMap::new();
        let mut lookup_refs: Vec<(String, SecretReference, Vec<String>)> = Vec::new();
        for (name, addr) in requests {
            let coords = self.operation_coordinates(*addr)?;
            let (vault, reference) = self.native_reference(&coords)?;
            match reference {
                Some(reference) if !reference_is_op_uri_safe(&vault, &reference) => {
                    let key = (
                        vault.clone(),
                        reference.item.clone(),
                        reference.section.clone(),
                        reference.field.clone(),
                    );
                    if let Some(index) = lookup_indices.get(&key) {
                        lookup_refs[*index].2.push(name.to_string());
                    } else {
                        lookup_indices.insert(key, lookup_refs.len());
                        lookup_refs.push((vault, reference, vec![name.to_string()]));
                    }
                }
                Some(reference) => {
                    let reference_uri = Self::reference_uri(&vault, &reference);
                    if let Some(index) = field_ref_indices.get(&reference_uri) {
                        field_refs[*index].1.push(name.to_string());
                    } else {
                        field_ref_indices.insert(reference_uri.clone(), field_refs.len());
                        let batch_ref = BatchRef {
                            uri: reference_uri,
                            vault: vault.clone(),
                            item: reference.item.clone(),
                        };
                        field_refs.push((batch_ref, vec![name.to_string()]));
                    }
                }
                None => whole_items
                    .entry(vault)
                    .or_default()
                    .push((name.to_string(), coords.item.clone())),
            }
        }

        let mut results = HashMap::new();
        for (vault, items) in whole_items {
            results.extend(self.get_items_batch(&vault, items)?);
        }

        let refs: Vec<BatchRef> = field_refs.iter().map(|(r, _)| r.clone()).collect();
        let values = self.read_reference_uris(&refs)?;
        for ((_, names), value) in field_refs.into_iter().zip(values) {
            if let Some(value) = value {
                for name in names {
                    results.insert(name, value.clone());
                }
            }
        }

        let values: Vec<Result<Option<SecretBytes>>> =
            super::map_concurrently(&lookup_refs, super::get_each_concurrency(), |(v, r, _)| {
                self.read_field_via_item(v, r)
            });
        for ((_, _, names), value) in lookup_refs.iter().zip(values) {
            if let Some(value) = value? {
                for name in names {
                    results.insert(name.clone(), value.clone());
                }
            }
        }

        Ok(results)
    }
}

impl OnePasswordProvider {
    /// Fetches the given `(request name, item title)` pairs from one vault:
    /// lists the vault once to resolve titles to ids, then pipes every matching
    /// id through one `op item get` process and extracts each value/password
    /// field from the returned JSON stream.
    ///
    /// Through a Connect server, which refuses `op item list`, each distinct
    /// title is read on its own with [`Self::read_item`] instead: an absent
    /// title is skipped, and any other error, a title shared by several items
    /// included, stops the batch and is returned.
    fn get_items_batch(
        &self,
        vault: &str,
        items: Vec<(String, String)>,
    ) -> Result<HashMap<String, SecretBytes>> {
        if self.connect_server {
            return self.get_items_by_title(vault, items);
        }

        // List all items in the vault once
        let args = vec!["item", "list", "--vault", vault, "--format", "json"];
        let output = self.execute_op_command(&args, None)?;

        #[derive(Deserialize)]
        struct ListItem {
            id: String,
            title: String,
        }

        let listed: Vec<ListItem> = serde_json::from_str(&output).unwrap_or_default();

        // Build a map of item titles to IDs for quick lookup
        let item_map: HashMap<String, String> = listed
            .into_iter()
            .map(|item| (item.title, item.id))
            .collect();

        // Find which titles exist and need to be fetched. Multiple request names
        // may resolve to one physical item, so fetch each id once and fan its
        // value back out afterwards.
        let mut fetch_indices: HashMap<String, usize> = HashMap::new();
        let mut to_fetch: Vec<(String, Vec<String>)> = Vec::new();
        for (name, title) in items {
            let Some(item_id) = item_map.get(&title) else {
                continue;
            };
            if let Some(index) = fetch_indices.get(item_id) {
                to_fetch[*index].1.push(name);
            } else {
                fetch_indices.insert(item_id.clone(), to_fetch.len());
                to_fetch.push((item_id.clone(), vec![name]));
            }
        }

        if to_fetch.is_empty() {
            return Ok(HashMap::new());
        }

        // Use the CLI's documented structured-input form. Raw newline-separated
        // IDs are not interpreted consistently across CLI versions, while a
        // JSON array of objects with an `id` key and an explicit `-` works for
        // every supported batch size. The CLI emits one JSON document per item.
        #[derive(Serialize)]
        struct ItemSpecifier<'a> {
            id: &'a str,
        }
        let input = serde_json::to_string(
            &to_fetch
                .iter()
                .map(|(item_id, _)| ItemSpecifier { id: item_id })
                .collect::<Vec<_>>(),
        )?;
        let output = self.execute_op_command(
            &["item", "get", "-", "--vault", vault, "--format", "json"],
            Some(&input),
        )?;

        let fetched: Vec<OnePasswordItem> =
            match serde_json::from_str::<Vec<OnePasswordItem>>(&output) {
                // Accept an array as well as the JSON stream emitted by current
                // CLI versions so this remains compatible with output changes.
                Ok(items) => items,
                Err(_) => serde_json::Deserializer::from_str(&output)
                    .into_iter::<OnePasswordItem>()
                    .collect::<std::result::Result<_, _>>()
                    .map_err(|error| {
                        SecretSpecError::ProviderOperationFailed(format!(
                            "1Password CLI returned invalid batched item JSON: {error}"
                        ))
                    })?,
            };

        let expected_count = to_fetch.len();
        let mut names_by_id: HashMap<String, Vec<String>> = to_fetch.into_iter().collect();

        let mut results = HashMap::new();
        for item in fetched {
            let item_id = item.id.as_deref().ok_or_else(|| {
                SecretSpecError::ProviderOperationFailed(
                    "1Password CLI batch response omitted an item ID".to_string(),
                )
            })?;
            let names = names_by_id.remove(item_id).ok_or_else(|| {
                SecretSpecError::ProviderOperationFailed(
                    "1Password CLI batch response contained an unexpected item".to_string(),
                )
            })?;
            if let Some(value) = Self::extract_value(&item) {
                for name in names {
                    results.insert(name, value.clone());
                }
            }
        }

        if !names_by_id.is_empty() {
            return Err(SecretSpecError::ProviderOperationFailed(format!(
                "1Password CLI returned {} of {expected_count} requested items",
                expected_count - names_by_id.len()
            )));
        }

        Ok(results)
    }

    /// [`Self::get_items_batch`] through a Connect server: one `op item get`
    /// per distinct title, in first-requested order, with the value fanned
    /// out to every request name that asked for it.
    fn get_items_by_title(
        &self,
        vault: &str,
        items: Vec<(String, String)>,
    ) -> Result<HashMap<String, SecretBytes>> {
        let mut title_indices: HashMap<String, usize> = HashMap::new();
        let mut titles: Vec<(String, Vec<String>)> = Vec::new();
        for (name, title) in items {
            if let Some(index) = title_indices.get(&title) {
                titles[*index].1.push(name);
            } else {
                title_indices.insert(title.clone(), titles.len());
                titles.push((title, vec![name]));
            }
        }

        let mut results = HashMap::new();
        for (title, names) in titles {
            if let Some(value) = self.read_item(vault, &title)? {
                for name in names {
                    results.insert(name, value.clone());
                }
            }
        }
        Ok(results)
    }
}

impl Default for OnePasswordProvider {
    /// Creates a OnePasswordProvider with default configuration.
    ///
    /// Uses interactive authentication and the "Private" vault by default.
    fn default() -> Self {
        Self::new(OnePasswordConfig::default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use url::Url;

    fn config(s: &str) -> OnePasswordConfig {
        OnePasswordConfig::try_from(&ProviderUrl::new(Url::parse(s).unwrap())).unwrap()
    }

    #[test]
    fn try_from_parses_account_and_vault() {
        let c = config("onepassword://work@Production");
        assert_eq!(c.account.as_deref(), Some("work"));
        assert_eq!(c.default_vault.as_deref(), Some("Production"));
        assert_eq!(c.service_account_token, None);
    }

    #[test]
    fn try_from_parses_vault_only() {
        let c = config("onepassword://Production");
        assert_eq!(c.account, None);
        assert_eq!(c.default_vault.as_deref(), Some("Production"));
    }

    #[test]
    fn same_entries_treats_an_implicit_vault_as_the_configured_default() {
        let provider = OnePasswordProvider::new(config("onepassword://Production"));
        let implicit = crate::config::NativeAddress {
            item: "API Key".to_string(),
            field: Some("credential".to_string()),
            ..Default::default()
        };
        let explicit = crate::config::NativeAddress {
            item: "API Key".to_string(),
            field: Some("credential".to_string()),
            vault: Some("Production".to_string()),
            ..Default::default()
        };

        assert!(
            provider
                .same_entries(
                    Address::Native(&implicit),
                    &provider,
                    Address::Native(&explicit),
                )
                .unwrap(),
            "addresses that operations send to one 1Password field must compare equal"
        );
    }

    #[test]
    fn same_entries_treats_an_implicit_field_as_the_value_field() {
        let provider = OnePasswordProvider::new(config("onepassword://Production"));
        let implicit = crate::config::NativeAddress {
            item: "API Key".to_string(),
            ..Default::default()
        };
        let explicit = crate::config::NativeAddress {
            item: "API Key".to_string(),
            field: Some("value".to_string()),
            ..Default::default()
        };

        assert!(
            provider
                .same_entries(
                    Address::Native(&implicit),
                    &provider,
                    Address::Native(&explicit),
                )
                .unwrap()
        );
    }

    #[test]
    fn same_entries_uses_explicit_vaults_instead_of_provider_defaults() {
        let production = OnePasswordProvider::new(config("onepassword://work@Production"));
        let development = OnePasswordProvider::new(config("onepassword://work@Development"));
        let address = crate::config::NativeAddress {
            item: "API Key".to_string(),
            field: Some("credential".to_string()),
            vault: Some("Shared".to_string()),
            ..Default::default()
        };

        assert!(
            production
                .same_entries(
                    Address::Native(&address),
                    &development,
                    Address::Native(&address),
                )
                .unwrap()
        );
    }

    /// Both userinfo spellings the token scheme used to accept are now refused,
    /// through the real construction path, in an error that says where the token
    /// belongs instead and never repeats the token back.
    ///
    /// The two spellings are refused by different checks — the password position
    /// by the shared URI gate, the username position by this provider — so both
    /// are exercised end to end rather than against this module's `try_from`.
    #[test]
    fn try_from_token_scheme_rejects_a_token_in_the_uri() {
        for source in [
            "onepassword+token://ops_tok@Private",
            "onepassword+token://acct:ops_tok@Private",
        ] {
            let Err(error) = Box::<dyn crate::provider::Provider>::try_from(source) else {
                panic!("{source} was accepted");
            };
            let message = error.to_string();
            assert!(
                message.contains("service_account_token"),
                "{source}: {message}"
            );
            assert!(!message.contains("ops_tok"), "{source}: {message}");
        }

        // The documented single-token form additionally names the environment
        // fallback and how to keep the scheme.
        let message = config_err("onepassword+token://ops_tok@Private").to_string();
        assert!(message.contains("OP_SERVICE_ACCOUNT_TOKEN"), "{message}");
        assert!(message.contains("onepassword+token://<vault>"), "{message}");
    }

    /// The scheme itself still selects service account authentication; only the
    /// embedded token is gone.
    #[test]
    fn try_from_token_scheme_without_a_token_selects_the_vault() {
        let c = config("onepassword+token://Private");
        assert_eq!(c.default_vault.as_deref(), Some("Private"));
        assert_eq!(c.service_account_token, None);
        assert_eq!(c.account, None);
    }

    #[test]
    fn try_from_reads_the_connect_parameter() {
        assert_eq!(config("onepassword://Production").connect, ConnectUse::Env);
        assert_eq!(
            config("onepassword://Production?connect=env").connect,
            ConnectUse::Env
        );
        let never = config("onepassword+token://Production?connect=never");
        assert_eq!(never.connect, ConnectUse::Never);
        assert_eq!(never.default_vault.as_deref(), Some("Production"));
    }

    #[test]
    fn try_from_rejects_other_query_parameters_and_values() {
        for (source, expected) in [
            (
                "onepassword://Production?connect=always",
                "must be `env`, `never` or `require`, not `always`",
            ),
            (
                "onepassword://Production?connect=",
                "must be `env`, `never` or `require`, not ``",
            ),
            (
                "onepassword://Production?connect=required",
                "must be `env`, `never` or `require`, not `required`",
            ),
            (
                "onepassword://Production?connect=Require",
                "must be `env`, `never` or `require`, not `Require`",
            ),
            (
                "onepassword://Production?connect=require&connect=never",
                "duplicate 1Password query parameter 'connect'",
            ),
            (
                "onepassword://Production?connect=never&connect=never",
                "duplicate 1Password query parameter 'connect'",
            ),
            (
                "onepassword://Production?conect=never",
                "unknown 1Password query parameter 'conect'",
            ),
        ] {
            let message = config_err(source).to_string();
            assert!(message.contains(expected), "{source}: {message}");
        }
    }

    #[test]
    fn uri_round_trips_connect_never() {
        for source in [
            "onepassword://Production?connect=never",
            "onepassword://work@Production?connect=never",
            "onepassword://?connect=never",
        ] {
            let provider = OnePasswordProvider::new(config(source));
            assert_eq!(provider.uri(), source);
            assert_eq!(config(&provider.uri()).connect, ConnectUse::Never);
        }
        // The default stays out of the URI.
        assert_eq!(
            OnePasswordProvider::new(config("onepassword://Production?connect=env")).uri(),
            "onepassword://Production"
        );
    }

    #[test]
    fn try_from_ignores_localhost_host() {
        let c = config("onepassword://localhost");
        assert_eq!(c.default_vault, None);
        assert_eq!(c.account, None);
    }

    // Note: the `"1password"` guard arm in `try_from` is effectively unreachable
    // via ProviderUrl, because `Url::parse` rejects schemes that start with a
    // digit (RFC 3986). It therefore cannot be exercised through a real URL.

    #[test]
    fn try_from_rejects_unknown_scheme() {
        let err =
            OnePasswordConfig::try_from(&ProviderUrl::new(Url::parse("keyring://vault").unwrap()))
                .unwrap_err();
        assert!(err.to_string().contains("Invalid scheme"));
    }

    #[test]
    fn get_vault_name_defaults_to_private() {
        let default = OnePasswordProvider::new(OnePasswordConfig::default());
        assert_eq!(default.get_vault_name(), "Private");

        let configured = OnePasswordProvider::new(config("onepassword://Production"));
        assert_eq!(configured.get_vault_name(), "Production");
    }

    #[test]
    fn format_item_name_default_and_custom() {
        let default = OnePasswordProvider::new(OnePasswordConfig::default());
        assert_eq!(
            default.format_item_name("proj", "KEY", "prod"),
            "secretspec/proj/prod/KEY"
        );

        let custom = OnePasswordProvider::new(OnePasswordConfig {
            folder_prefix: Some("{project}-{key}".to_string()),
            ..Default::default()
        });
        assert_eq!(custom.format_item_name("proj", "KEY", "prod"), "proj-KEY");
    }

    #[test]
    fn uri_for_account_round_trips() {
        let provider = OnePasswordProvider::new(config("onepassword://work@Production"));
        assert_eq!(provider.uri(), "onepassword://work@Production");
    }

    #[test]
    fn uri_for_token_does_not_leak_secret() {
        // The token now reaches the config from a provider credential or the
        // environment rather than the URI, and still must not resurface in the
        // `uri()` the audit log persists.
        let mut config = config("onepassword+token://Private");
        config.service_account_token = Some("ops_secret_tok".to_string());
        let provider = OnePasswordProvider::new(config);
        let uri = provider.uri();
        assert_eq!(uri, "onepassword+token://Private");
        assert!(!uri.contains("ops_secret_tok"));
    }

    fn config_err(s: &str) -> SecretSpecError {
        OnePasswordConfig::try_from(&ProviderUrl::new(Url::parse(s).unwrap())).unwrap_err()
    }

    /// Every URI shape that used to be an instance-level reference now errors
    /// with a pointer at the `ref` table.
    #[test]
    fn item_paths_are_rejected_with_ref_hint() {
        // A full reference gets the exact translation.
        let err = config_err("op://Infra/db/password");
        assert!(
            err.to_string()
                .contains("ref = { vault = \"Infra\", item = \"db\", field = \"password\" }"),
            "{err}"
        );

        // A bare op:// with no path still points at `ref`.
        let err = config_err("op://Infra");
        assert!(
            err.to_string().contains("addressed with a secret's `ref`"),
            "{err}"
        );

        // Odd shapes (single segment, too deep) get the generic pointer.
        let err = config_err("onepassword://vault/Production");
        assert!(
            err.to_string().contains("addressed with a secret's `ref`"),
            "{err}"
        );
        let err = config_err("op://Infra/a/b/c/d");
        assert!(
            err.to_string().contains("addressed with a secret's `ref`"),
            "{err}"
        );
    }

    #[test]
    fn pasted_reference_hint_preserves_spaces() {
        // Spaces in vault and item names must survive into the translation
        // hint, since users paste references straight from the 1Password app.
        let Err(err) = Box::<dyn Provider>::try_from("op://Prod Vault/My Item/field") else {
            panic!("op:// provider spec must be rejected");
        };
        assert!(
            err.to_string().contains(
                "ref = { vault = \"Prod Vault\", item = \"My Item\", field = \"field\" }"
            ),
            "{err}"
        );
    }

    /// A native address maps its coordinates onto the internal reference: the
    /// `vault` key overrides the store's default vault, `section` and `field`
    /// carry through.
    #[test]
    fn native_address_maps_coordinates_with_vault_override() {
        let provider = OnePasswordProvider::new(config("onepassword://Personal"));
        let addr = crate::config::NativeAddress {
            item: "db".into(),
            field: Some("password".into()),
            section: Some("api".into()),
            vault: Some("Production".into()),
            ..Default::default()
        };
        let (vault, reference) = provider.native_reference(&addr).unwrap();
        assert_eq!(vault, "Production");
        let reference = reference.expect("field-addressed reference");
        assert_eq!(
            OnePasswordProvider::reference_uri(&vault, &reference),
            "op://Production/db/api/password"
        );
    }

    /// Without a `vault` key, the store URI's vault applies.
    #[test]
    fn native_address_vault_defaults_to_store_vault() {
        let provider = OnePasswordProvider::new(config("onepassword://Personal"));
        let addr = crate::config::NativeAddress {
            item: "db".into(),
            field: Some("password".into()),
            ..Default::default()
        };
        let (vault, _) = provider.native_reference(&addr).unwrap();
        assert_eq!(vault, "Personal");
    }

    /// A whole-item address (no `field`) resolves to no internal reference:
    /// reads go through the convention item extraction.
    #[test]
    fn native_address_without_field_names_the_whole_item() {
        let provider = OnePasswordProvider::new(config("onepassword://Personal"));
        let addr = crate::config::NativeAddress {
            item: "My API Item".into(),
            ..Default::default()
        };
        let (_, reference) = provider.native_reference(&addr).unwrap();
        assert!(reference.is_none());
    }

    /// 1Password items are not versioned; the coordinate is rejected.
    #[test]
    fn native_address_rejects_version() {
        let provider = OnePasswordProvider::new(config("onepassword://Personal"));
        let addr = crate::config::NativeAddress {
            item: "db".into(),
            version: Some("3".into()),
            ..Default::default()
        };
        let err = provider.resolve_coords(Address::Native(&addr)).unwrap_err();
        assert!(err.to_string().contains("`version`"), "{err}");
    }

    /// A `section` only makes sense when addressing a `field` within it.
    #[test]
    fn native_address_section_requires_field() {
        let provider = OnePasswordProvider::new(config("onepassword://Personal"));
        let addr = crate::config::NativeAddress {
            item: "db".into(),
            section: Some("api".into()),
            ..Default::default()
        };
        let err = provider.native_reference(&addr).unwrap_err();
        assert!(err.to_string().contains("need a `field`"), "{err}");
    }

    fn command_args(command: &Command) -> Vec<String> {
        command
            .get_args()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect()
    }

    #[test]
    fn set_conceals_the_value_field_on_new_items() {
        let mut provider = OnePasswordProvider::new(config("onepassword://Personal"));
        provider.command_override = Some(std::sync::Arc::new(|command, stdin| {
            let args = command_args(command);
            if args == ["item", "list", "--vault", "Personal", "--format", "json"] {
                return Ok("[]".to_string());
            }
            assert_eq!(args, ["item", "create", "--vault", "Personal", "-"]);
            let template: serde_json::Value = serde_json::from_str(stdin.unwrap()).unwrap();
            assert_eq!(template["title"], "secretspec/proj/prod/API_KEY");
            assert_eq!(template["category"], "SECURE_NOTE");
            assert_eq!(
                template["fields"],
                serde_json::json!([
                    {"label": "project", "type": "STRING", "value": "proj"},
                    {"label": "key", "type": "STRING", "value": "API_KEY"},
                    {"label": "value", "type": "CONCEALED", "value": "test secret"},
                ])
            );
            Ok(String::new())
        }));

        provider
            .set(
                Address::Convention {
                    project: "proj",
                    profile: "prod",
                    key: "API_KEY",
                },
                &SecretBytes::from_utf8("test secret"),
            )
            .unwrap();
    }

    fn framed_output(template: &InjectTemplate, values: &[&str]) -> String {
        let mut output = String::new();
        for ((start, end), value) in template.frames.iter().zip(values) {
            output.push_str(start);
            output.push_str(value);
            output.push_str(end);
        }
        output
    }

    fn secret_matches(results: &HashMap<String, SecretBytes>, name: &str, expected: &str) -> bool {
        results
            .get(name)
            .is_some_and(|value| value.expose_secret() == expected.as_bytes())
    }

    #[test]
    fn inject_template_round_trips_arbitrary_utf8_values() {
        let references: Vec<String> = (0..7)
            .map(|index| format!("op://vault/item/{index}"))
            .collect();
        let template = InjectTemplate::new(&references, "deterministic-nonce");
        let values = [
            "contains=equals",
            "\"quoted\"",
            r"back\slash",
            "Zażółć gęślą jaźń 🔐",
            "",
            " spaces stay ",
            "first line\nsecond line\nthird line",
        ];

        for reference in &references {
            let expression = format!("{{{{ {reference} }}}}");
            assert_eq!(template.input.matches(&expression).count(), 1);
        }
        assert!(
            values
                .iter()
                .filter(|value| !value.is_empty())
                .all(|value| !template.input.contains(value))
        );

        let parsed = template.parse(&framed_output(&template, &values)).unwrap();
        assert!(
            parsed
                .iter()
                .zip(values)
                .all(|(actual, expected)| actual == expected)
        );
    }

    #[test]
    fn inject_parser_accepts_cli_trailing_newline_without_trimming_values() {
        let references = vec!["op://vault/item/one".to_string()];
        let template = InjectTemplate::new(&references, "deterministic-nonce");
        let value = " secret whitespace stays \n";
        let output = format!("{}\n", framed_output(&template, &[value]));

        assert_eq!(template.parse(&output).unwrap(), [value]);
    }

    #[test]
    fn inject_parser_rejects_malformed_output_without_echoing_it() {
        let references = vec![
            "op://vault/item/one".to_string(),
            "op://vault/item/two".to_string(),
        ];
        let template = InjectTemplate::new(&references, "deterministic-nonce");
        let valid = framed_output(&template, &["first", "second"]);
        let (first_start, first_end) = &template.frames[0];
        let (second_start, second_end) = &template.frames[1];
        let sensitive = "DO_NOT_ECHO_PLAINTEXT";
        let malformed = [
            valid.trim_end_matches(second_end).to_string(),
            format!("{valid}{first_start}{first_end}"),
            format!("{second_start}second{second_end}{first_start}first{first_end}"),
            format!("unexpected{valid}"),
            format!("{valid}\n\n"),
            format!("{valid} \n"),
            format!(
                "{first_start}{sensitive}{first_end}{first_end}{second_start}second{second_end}"
            ),
        ];

        for output in malformed {
            let error = template.parse(&output).unwrap_err().to_string();
            assert_eq!(
                error,
                "Provider operation failed: 1Password CLI returned malformed output from 'op inject'"
            );
            assert!(!error.contains(sensitive));
            assert!(!error.contains(&output));
        }
    }

    #[cfg(unix)]
    #[test]
    fn file_credential_bytes_reach_op_without_environment_fallback() {
        use crate::config::{CredentialSource, NativeAddress};
        use std::os::unix::ffi::OsStrExt;

        let _lock = crate::tests::scrub_resolution_env();
        let _env = crate::tests::EnvVarGuard::set(OP_SERVICE_ACCOUNT_TOKEN_ENV, "another-identity");
        let dir = tempfile::tempdir().unwrap();
        let bytes = b"explicit-token\xff";
        std::fs::write(dir.path().join("token"), bytes).unwrap();
        let secrets = crate::tests::secrets_with_credential_alias(
            "onepassword://",
            HashMap::from([(
                SERVICE_ACCOUNT_TOKEN.into(),
                CredentialSource {
                    provider: format!("file://{}", dir.path().display()),
                    reference: Some(NativeAddress {
                        item: "token".into(),
                        ..Default::default()
                    }),
                },
            )]),
        );
        let credentials = secrets
            .resolve_provider_credentials("target", "default")
            .unwrap();

        let mut provider = OnePasswordProvider::new(OnePasswordConfig::default());
        provider.with_credentials(credentials);
        provider.command_override = Some(std::sync::Arc::new(move |command, _| {
            let token = command
                .get_envs()
                .find(|(key, _)| *key == OP_SERVICE_ACCOUNT_TOKEN_ENV)
                .unwrap()
                .1
                .unwrap();
            assert_eq!(token.as_bytes(), bytes);
            Ok("selected explicit credential".into())
        }));
        assert_eq!(
            provider.execute_op_command(&["whoami"], None).unwrap(),
            "selected explicit credential"
        );

        let scope = provider.auth_scope_key();
        provider.with_credentials(ProviderCredentials::from([(
            SERVICE_ACCOUNT_TOKEN.into(),
            SecretBytes::from_slice(b"explicit-token\xfe"),
        )]));
        assert_ne!(scope, provider.auth_scope_key());
    }

    #[test]
    fn nul_credential_fails_before_op_can_use_another_identity() {
        let _lock = crate::tests::scrub_resolution_env();
        let _env = crate::tests::EnvVarGuard::set(OP_SERVICE_ACCOUNT_TOKEN_ENV, "another-identity");
        let mut provider = OnePasswordProvider::new(OnePasswordConfig::default());
        provider.with_credentials(ProviderCredentials::from([(
            SERVICE_ACCOUNT_TOKEN.into(),
            SecretBytes::from_slice(b"private-token\0"),
        )]));
        provider.command_override = Some(std::sync::Arc::new(|_, _| panic!("op must not run")));
        let error = provider.execute_op_command(&["whoami"], None).unwrap_err();
        assert!(error.to_string().contains("NUL"));
        assert!(!format!("{error:?}: {error}").contains("private-token"));
    }

    #[test]
    fn multiple_field_refs_use_one_inject_and_fan_out_duplicates() {
        use std::sync::{Arc, Mutex};

        #[derive(Debug)]
        struct ObservedCall {
            args: Vec<String>,
            template: String,
            token_is_set: bool,
        }

        let calls = Arc::new(Mutex::new(Vec::<ObservedCall>::new()));
        let observed = Arc::clone(&calls);
        let mut provider = OnePasswordProvider::new(OnePasswordConfig {
            account: Some("work".to_string()),
            default_vault: Some("Personal Vault".to_string()),
            service_account_token: Some("ops_test_token".to_string()),
            ..Default::default()
        });
        provider.command_override = Some(Arc::new(move |command, stdin| {
            let args = command_args(command);
            let token_is_set = command.get_envs().any(|(key, value)| {
                key == OP_SERVICE_ACCOUNT_TOKEN_ENV
                    && value.is_some_and(|value| value == "ops_test_token")
            });
            let template = stdin.expect("inject stdin").to_string();
            observed.lock().unwrap().push(ObservedCall {
                args,
                template: template.clone(),
                token_is_set,
            });
            Ok(template
                .replace(
                    "{{ op://Personal Vault/API Key/password }}",
                    "first=\"value\"\\with\nlines 🔐",
                )
                .replace(
                    "{{ op://Prod Vault/Database/API Section/client secret }}",
                    "",
                ))
        }));

        let first = crate::config::NativeAddress {
            item: "API Key".to_string(),
            field: Some("password".to_string()),
            ..Default::default()
        };
        let duplicate = first.clone();
        let second = crate::config::NativeAddress {
            item: "Database".to_string(),
            section: Some("API Section".to_string()),
            field: Some("client secret".to_string()),
            vault: Some("Prod Vault".to_string()),
            ..Default::default()
        };
        let results = provider
            .get_many(&[
                ("FIRST", Address::Native(&first)),
                ("FIRST_COPY", Address::Native(&duplicate)),
                ("SECOND", Address::Native(&second)),
            ])
            .unwrap();

        let calls = calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].args, ["--account", "work", "inject"]);
        assert!(calls[0].token_is_set);
        assert_eq!(
            calls[0]
                .template
                .matches("{{ op://Personal Vault/API Key/password }}")
                .count(),
            1
        );
        assert_eq!(
            calls[0]
                .template
                .matches("{{ op://Prod Vault/Database/API Section/client secret }}")
                .count(),
            1
        );
        assert!(!calls[0].template.contains("first=\"value\""));
        assert!(secret_matches(
            &results,
            "FIRST",
            "first=\"value\"\\with\nlines 🔐"
        ));
        assert!(secret_matches(
            &results,
            "FIRST_COPY",
            "first=\"value\"\\with\nlines 🔐"
        ));
        assert!(secret_matches(&results, "SECOND", ""));
    }

    #[test]
    fn one_unique_field_ref_uses_one_read_and_fans_out() {
        use std::sync::{Arc, Mutex};

        let calls = Arc::new(Mutex::new(Vec::<Vec<String>>::new()));
        let observed = Arc::clone(&calls);
        let mut provider = OnePasswordProvider::new(config("onepassword://Personal"));
        provider.command_override = Some(Arc::new(move |command, stdin| {
            assert!(stdin.is_none());
            observed.lock().unwrap().push(command_args(command));
            Ok("single value".to_string())
        }));

        let address = crate::config::NativeAddress {
            item: "API Key".to_string(),
            field: Some("password".to_string()),
            ..Default::default()
        };
        let results = provider
            .get_many(&[
                ("FIRST", Address::Native(&address)),
                ("SECOND", Address::Native(&address)),
            ])
            .unwrap();

        let calls = calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(
            calls[0],
            ["read", "--no-newline", "op://Personal/API Key/password"]
        );
        assert!(secret_matches(&results, "FIRST", "single value"));
        assert!(secret_matches(&results, "SECOND", "single value"));
    }

    #[test]
    fn inject_failure_falls_back_and_omits_missing_references() {
        use std::sync::{Arc, Mutex};

        let calls = Arc::new(Mutex::new(Vec::<Vec<String>>::new()));
        let observed = Arc::clone(&calls);
        let mut provider = OnePasswordProvider::new(config("onepassword://Personal"));
        provider.command_override = Some(Arc::new(move |command, _stdin| {
            let args = command_args(command);
            observed.lock().unwrap().push(args.clone());
            match args.first().map(String::as_str) {
                Some("inject") => Err(SecretSpecError::ProviderOperationFailed(
                    "one field is missing".to_string(),
                )),
                // Recovery's vault listing: the item exists (only the field is
                // missing), so both refs stay retained and fall through to the
                // per-secret reads below.
                Some("item") => Ok(r#"[{"id":"item-id","title":"Item"}]"#.to_string()),
                Some("read") if args.last().is_some_and(|arg| arg.ends_with("/present")) => {
                    Ok("available".to_string())
                }
                Some("read") => Err(SecretSpecError::ProviderOperationFailed(
                    "item doesn't have a field with this name".to_string(),
                )),
                _ => unreachable!("unexpected mocked command"),
            }
        }));

        let present = crate::config::NativeAddress {
            item: "Item".to_string(),
            field: Some("present".to_string()),
            ..Default::default()
        };
        let missing = crate::config::NativeAddress {
            item: "Item".to_string(),
            field: Some("missing".to_string()),
            ..Default::default()
        };
        let results = provider
            .get_many(&[
                ("PRESENT", Address::Native(&present)),
                ("MISSING", Address::Native(&missing)),
                ("MISSING_COPY", Address::Native(&missing)),
            ])
            .unwrap();

        let calls = calls.lock().unwrap();
        assert_eq!(calls.len(), 4, "inject + one vault listing + two reads");
        assert_eq!(calls[0], ["inject"]);
        assert_eq!(calls.iter().filter(|args| args[0] == "item").count(), 1);
        assert_eq!(calls.iter().filter(|args| args[0] == "read").count(), 2);
        assert!(secret_matches(&results, "PRESENT", "available"));
        assert!(!results.contains_key("MISSING"));
        assert!(!results.contains_key("MISSING_COPY"));
    }

    #[test]
    fn inject_failure_fallback_preserves_bounded_concurrency() {
        use std::{
            sync::{
                Arc,
                atomic::{AtomicUsize, Ordering},
            },
            time::Duration,
        };

        let _lock = crate::tests::scrub_resolution_env();
        let _concurrency =
            crate::tests::EnvVarGuard::set(super::super::GET_EACH_CONCURRENCY_ENV, "3");

        let current = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let reads = Arc::new(AtomicUsize::new(0));
        let mut provider = OnePasswordProvider::new(config("onepassword://Personal"));
        provider.command_override = Some(Arc::new({
            let current = Arc::clone(&current);
            let peak = Arc::clone(&peak);
            let reads = Arc::clone(&reads);
            move |command, _stdin| {
                let args = command_args(command);
                if args.first().is_some_and(|arg| arg == "inject") {
                    return Err(SecretSpecError::ProviderOperationFailed(
                        "one field is missing".to_string(),
                    ));
                }
                if args.first().is_some_and(|arg| arg == "item") {
                    // Recovery's vault listing: the item exists, so every ref
                    // stays retained and falls through to the per-secret reads
                    // this test measures the concurrency of.
                    return Ok(r#"[{"id":"item-id","title":"Item"}]"#.to_string());
                }

                assert_eq!(args.first().map(String::as_str), Some("read"));
                reads.fetch_add(1, Ordering::SeqCst);
                let active = current.fetch_add(1, Ordering::SeqCst) + 1;
                peak.fetch_max(active, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(80));
                current.fetch_sub(1, Ordering::SeqCst);
                Ok(args.last().expect("reference URI").clone())
            }
        }));

        let refs: Vec<BatchRef> = (0..10)
            .map(|index| BatchRef {
                uri: format!("op://Personal/Item/field-{index}"),
                vault: "Personal".to_string(),
                item: "Item".to_string(),
            })
            .collect();
        let values = provider.read_reference_uris(&refs).unwrap();

        assert_eq!(reads.load(Ordering::SeqCst), refs.len());
        assert!(
            peak.load(Ordering::SeqCst) <= 3,
            "fallback exceeded the configured concurrency cap"
        );
        assert!(
            peak.load(Ordering::SeqCst) >= 2,
            "fallback unexpectedly processed every reference serially"
        );
        assert!(values.iter().zip(&refs).all(|(value, r)| {
            value
                .as_ref()
                .is_some_and(|value| value.expose_secret() == r.uri.as_bytes())
        }));
    }

    #[test]
    fn auth_failure_on_inject_fails_fast_without_fanout() {
        use std::sync::{Arc, Mutex};

        let calls = Arc::new(Mutex::new(Vec::<Vec<String>>::new()));
        let observed = Arc::clone(&calls);
        let mut provider = OnePasswordProvider::new(config("onepassword://Personal"));
        provider.command_override = Some(Arc::new(move |command, _stdin| {
            observed.lock().unwrap().push(command_args(command));
            Err(SecretSpecError::ProviderOperationFailed(
                "[ERROR] 2026/08/14 00:00:00 error initializing client: found no accounts for filter \"x\"".to_string(),
            ))
        }));

        let first = crate::config::NativeAddress {
            item: "API Key".to_string(),
            field: Some("password".to_string()),
            ..Default::default()
        };
        let second = crate::config::NativeAddress {
            item: "Database".to_string(),
            field: Some("secret".to_string()),
            ..Default::default()
        };
        let error = provider
            .get_many(&[
                ("FIRST", Address::Native(&first)),
                ("SECOND", Address::Native(&second)),
            ])
            .unwrap_err();

        assert!(error.to_string().contains("error initializing client"));
        assert_eq!(
            calls.lock().unwrap().len(),
            1,
            "auth failure must not retry or fan out"
        );
    }

    #[test]
    fn inject_error_classification_separates_auth_from_data() {
        let auth_authentication_required =
            SecretSpecError::ProviderOperationFailed(AUTH_REQUIRED_HELP.to_string());
        let auth_authorization_prompt = SecretSpecError::ProviderOperationFailed(
            "[ERROR] 2026/08/14 00:00:00 authorization prompt dismissed, please try again"
                .to_string(),
        );
        let auth_error_initializing_client = SecretSpecError::ProviderOperationFailed(
            "[ERROR] 2026/08/14 00:00:00 error initializing client: found no accounts for filter \"x\"".to_string(),
        );
        let cli_not_installed =
            SecretSpecError::ProviderOperationFailed(OP_NOT_INSTALLED_HELP.to_string());
        let data = SecretSpecError::ProviderOperationFailed(
            "[ERROR] 2026/08/14 00:00:00 could not resolve item UUID for item X: could not find item X in vault abc".to_string(),
        );
        assert!(!inject_error_is_recoverable(&auth_authentication_required));
        assert!(!inject_error_is_recoverable(&auth_authorization_prompt));
        assert!(!inject_error_is_recoverable(
            &auth_error_initializing_client
        ));
        assert!(!inject_error_is_recoverable(&cli_not_installed));
        assert!(inject_error_is_recoverable(&data));

        for item in [
            "Authentication Required",
            "Authorization Prompt",
            "Error Initializing Client",
        ] {
            let missing_item = SecretSpecError::ProviderOperationFailed(format!(
                "[ERROR] 2026/08/14 00:00:00 could not resolve item UUID for item {item}: could not find item {item} in vault abc"
            ));
            assert!(
                inject_error_is_recoverable(&missing_item),
                "auth-like item name {item:?} must remain a recoverable data error"
            );
        }
    }

    #[test]
    fn missing_item_drops_ref_and_retries_batch_once() {
        use std::sync::{Arc, Mutex};

        let calls = Arc::new(Mutex::new(Vec::<(Vec<String>, Option<String>)>::new()));
        let observed = Arc::clone(&calls);
        let mut provider = OnePasswordProvider::new(config("onepassword://Personal"));
        provider.command_override = Some(Arc::new(move |command, stdin| {
            let args = command_args(command);
            let mut log = observed.lock().unwrap();
            let call_index = log.len();
            log.push((args.clone(), stdin.map(str::to_string)));
            drop(log);
            match call_index {
                0 => {
                    assert!(args.contains(&"inject".to_string()));
                    Err(SecretSpecError::ProviderOperationFailed(
                        "[ERROR] could not resolve item UUID for item Ghost: could not find item Ghost in vault abc".to_string(),
                    ))
                }
                1 => {
                    assert_eq!(
                        args,
                        [
                            "item",
                            "list",
                            "--vault",
                            "Personal",
                            "--include-archive",
                            "--format",
                            "json"
                        ]
                    );
                    Ok(
                        r#"[{"id":"aaa111","title":"API Key"},{"id":"bbb222","title":"Database"}]"#
                            .to_string(),
                    )
                }
                2 => {
                    let template = stdin.expect("retry inject stdin").to_string();
                    assert!(args.contains(&"inject".to_string()));
                    assert!(
                        !template.contains("Ghost"),
                        "dropped ref must not be retried"
                    );
                    Ok(template
                        .replace("{{ op://Personal/API Key/password }}", "alpha")
                        .replace("{{ op://Personal/Database/secret }}", "beta"))
                }
                _ => panic!("no further op calls expected"),
            }
        }));

        let first = crate::config::NativeAddress {
            item: "API Key".to_string(),
            field: Some("password".to_string()),
            ..Default::default()
        };
        let ghost = crate::config::NativeAddress {
            item: "Ghost".to_string(),
            field: Some("credential".to_string()),
            ..Default::default()
        };
        let second = crate::config::NativeAddress {
            item: "Database".to_string(),
            field: Some("secret".to_string()),
            ..Default::default()
        };
        let results = provider
            .get_many(&[
                ("FIRST", Address::Native(&first)),
                ("GHOST", Address::Native(&ghost)),
                ("SECOND", Address::Native(&second)),
            ])
            .unwrap();

        assert_eq!(calls.lock().unwrap().len(), 3);
        assert!(secret_matches(&results, "FIRST", "alpha"));
        assert!(secret_matches(&results, "SECOND", "beta"));
        assert!(
            !results.contains_key("GHOST"),
            "missing item resolves as absent"
        );
    }

    #[test]
    fn missing_item_check_is_case_insensitive_and_retains_match() {
        use std::sync::{Arc, Mutex};

        let calls = Arc::new(Mutex::new(Vec::<(Vec<String>, Option<String>)>::new()));
        let observed = Arc::clone(&calls);
        let mut provider = OnePasswordProvider::new(config("onepassword://Personal"));
        provider.command_override = Some(Arc::new(move |command, stdin| {
            let args = command_args(command);
            let mut log = observed.lock().unwrap();
            let call_index = log.len();
            log.push((args.clone(), stdin.map(str::to_string)));
            drop(log);
            match call_index {
                0 => {
                    assert!(args.contains(&"inject".to_string()));
                    Err(SecretSpecError::ProviderOperationFailed(
                        "[ERROR] could not resolve item UUID for item Ghost: could not find item Ghost in vault abc".to_string(),
                    ))
                }
                1 => {
                    assert_eq!(
                        args,
                        [
                            "item",
                            "list",
                            "--vault",
                            "Personal",
                            "--include-archive",
                            "--format",
                            "json"
                        ]
                    );
                    // Listing returns the title lower-cased; the ref uses "API Key".
                    // The match must be case-insensitive, so this ref stays retained.
                    Ok(
                        r#"[{"id":"aaa111","title":"api key"},{"id":"bbb222","title":"Database"}]"#
                            .to_string(),
                    )
                }
                2 => {
                    let template = stdin.expect("retry inject stdin").to_string();
                    assert!(args.contains(&"inject".to_string()));
                    assert!(
                        !template.contains("Ghost"),
                        "dropped ref must not be retried"
                    );
                    assert!(
                        template.contains("{{ op://Personal/API Key/password }}"),
                        "case-different title match must retain the ref for retry"
                    );
                    Ok(template
                        .replace("{{ op://Personal/API Key/password }}", "alpha")
                        .replace("{{ op://Personal/Database/secret }}", "beta"))
                }
                _ => panic!("no further op calls expected"),
            }
        }));

        let first = crate::config::NativeAddress {
            item: "API Key".to_string(),
            field: Some("password".to_string()),
            ..Default::default()
        };
        let ghost = crate::config::NativeAddress {
            item: "Ghost".to_string(),
            field: Some("credential".to_string()),
            ..Default::default()
        };
        let second = crate::config::NativeAddress {
            item: "Database".to_string(),
            field: Some("secret".to_string()),
            ..Default::default()
        };
        let results = provider
            .get_many(&[
                ("FIRST", Address::Native(&first)),
                ("GHOST", Address::Native(&ghost)),
                ("SECOND", Address::Native(&second)),
            ])
            .unwrap();

        assert_eq!(calls.lock().unwrap().len(), 3);
        assert!(secret_matches(&results, "FIRST", "alpha"));
        assert!(secret_matches(&results, "SECOND", "beta"));
        assert!(
            !results.contains_key("GHOST"),
            "missing item resolves as absent"
        );
    }

    #[test]
    fn multi_vault_recovery_lists_each_vault_once() {
        use std::collections::HashSet;
        use std::sync::{Arc, Mutex};

        let calls = Arc::new(Mutex::new(Vec::<Vec<String>>::new()));
        let observed = Arc::clone(&calls);
        let mut provider = OnePasswordProvider::new(config("onepassword://Personal"));
        provider.command_override = Some(Arc::new(move |command, stdin| {
            let args = command_args(command);
            observed.lock().unwrap().push(args.clone());
            if args.contains(&"inject".to_string()) {
                return Err(SecretSpecError::ProviderOperationFailed(
                    "[ERROR] could not resolve item UUID for item X: could not find item X in vault abc".to_string(),
                ));
            }
            if args.first().map(String::as_str) == Some("item") {
                let vault = args.get(3).expect("--vault value").as_str();
                let body = match vault {
                    "Personal" => r#"[{"id":"aaa111","title":"API Key"}]"#,
                    "Work" => r#"[{"id":"bbb222","title":"Secret"}]"#,
                    other => panic!("unexpected vault {other}"),
                };
                return Ok(body.to_string());
            }
            assert_eq!(args.first().map(String::as_str), Some("read"));
            assert!(stdin.is_none());
            Ok(format!("value-for-{}", args.last().expect("reference URI")))
        }));

        let first = crate::config::NativeAddress {
            item: "API Key".to_string(),
            field: Some("password".to_string()),
            ..Default::default()
        };
        let second = crate::config::NativeAddress {
            item: "Secret".to_string(),
            field: Some("value".to_string()),
            vault: Some("Work".to_string()),
            ..Default::default()
        };
        let results = provider
            .get_many(&[
                ("FIRST", Address::Native(&first)),
                ("SECOND", Address::Native(&second)),
            ])
            .unwrap();

        let calls = calls.lock().unwrap();
        let list_calls: Vec<&Vec<String>> = calls
            .iter()
            .filter(|args| args.first().map(String::as_str) == Some("item"))
            .collect();
        assert_eq!(
            list_calls.len(),
            2,
            "one `item list` call per distinct vault"
        );
        let listed_vaults: HashSet<&str> = list_calls.iter().map(|args| args[3].as_str()).collect();
        assert!(listed_vaults.contains("Personal"));
        assert!(listed_vaults.contains("Work"));
        assert_eq!(
            calls
                .iter()
                .filter(|args| args.first().map(String::as_str) == Some("inject"))
                .count(),
            1
        );
        assert_eq!(
            calls
                .iter()
                .filter(|args| args.first().map(String::as_str) == Some("read"))
                .count(),
            2
        );
        assert!(secret_matches(
            &results,
            "FIRST",
            "value-for-op://Personal/API Key/password"
        ));
        assert!(secret_matches(
            &results,
            "SECOND",
            "value-for-op://Work/Secret/value"
        ));
    }

    #[test]
    fn failed_retry_falls_back_to_reads_for_retained_refs_only() {
        use std::sync::{Arc, Mutex};

        let calls = Arc::new(Mutex::new(Vec::<(Vec<String>, Option<String>)>::new()));
        let observed = Arc::clone(&calls);
        let mut provider = OnePasswordProvider::new(config("onepassword://Personal"));
        provider.command_override = Some(Arc::new(move |command, stdin| {
            let args = command_args(command);
            let mut log = observed.lock().unwrap();
            let call_index = log.len();
            log.push((args.clone(), stdin.map(str::to_string)));
            drop(log);
            match call_index {
                0 => Err(SecretSpecError::ProviderOperationFailed(
                    "[ERROR] could not resolve item UUID for item Ghost: could not find item Ghost in vault abc".to_string(),
                )),
                1 => {
                    assert_eq!(args, ["item", "list", "--vault", "Personal", "--include-archive", "--format", "json"]);
                    Ok(r#"[{"id":"aaa111","title":"API Key"},{"id":"bbb222","title":"Database"}]"#.to_string())
                }
                2 => {
                    assert!(args.contains(&"inject".to_string()));
                    Err(SecretSpecError::ProviderOperationFailed(
                        "[ERROR] item 'Personal/API Key' does not have a field 'password'".to_string(),
                    ))
                }
                index => {
                    assert_eq!(args[0], "read", "post-retry recovery must use per-ref reads");
                    let uri = &args[2];
                    assert!(!uri.contains("Ghost"), "dropped ref must not be individually read");
                    assert!(index <= 4, "exactly one read per retained ref");
                    if uri.contains("API Key") {
                        Err(SecretSpecError::ProviderOperationFailed(
                            "[ERROR] item Personal/API Key doesn't have a field password".to_string(),
                        ))
                    } else {
                        Ok("beta".to_string())
                    }
                }
            }
        }));

        let first = crate::config::NativeAddress {
            item: "API Key".to_string(),
            field: Some("password".to_string()),
            ..Default::default()
        };
        let ghost = crate::config::NativeAddress {
            item: "Ghost".to_string(),
            field: Some("credential".to_string()),
            ..Default::default()
        };
        let second = crate::config::NativeAddress {
            item: "Database".to_string(),
            field: Some("secret".to_string()),
            ..Default::default()
        };
        let results = provider
            .get_many(&[
                ("FIRST", Address::Native(&first)),
                ("GHOST", Address::Native(&ghost)),
                ("SECOND", Address::Native(&second)),
            ])
            .unwrap();

        assert_eq!(
            calls.lock().unwrap().len(),
            5,
            "inject, list, retry inject, 2 reads"
        );
        assert!(
            !results.contains_key("GHOST"),
            "listed-missing ref stays absent, never read"
        );
        assert!(
            !results.contains_key("FIRST"),
            "field-miss on read resolves as absent"
        );
        assert!(secret_matches(&results, "SECOND", "beta"));
    }

    #[test]
    fn failed_item_list_falls_back_to_reads_for_all_refs() {
        use std::sync::{Arc, Mutex};

        let calls = Arc::new(Mutex::new(Vec::<(Vec<String>, Option<String>)>::new()));
        let observed = Arc::clone(&calls);
        let mut provider = OnePasswordProvider::new(config("onepassword://Personal"));
        provider.command_override = Some(Arc::new(move |command, stdin| {
            let args = command_args(command);
            let mut log = observed.lock().unwrap();
            let call_index = log.len();
            log.push((args.clone(), stdin.map(str::to_string)));
            drop(log);
            match call_index {
                0 => Err(SecretSpecError::ProviderOperationFailed(
                    "[ERROR] could not resolve item UUID for item Ghost: could not find item Ghost in vault abc".to_string(),
                )),
                1 => {
                    assert_eq!(args, ["item", "list", "--vault", "Personal", "--include-archive", "--format", "json"]);
                    Err(SecretSpecError::ProviderOperationFailed(
                        "[ERROR] vault listing unavailable".to_string(),
                    ))
                }
                index => {
                    assert_eq!(args[0], "read", "full fallback must use per-ref reads");
                    let uri = &args[2];
                    assert!(index <= 4, "exactly one read per ref, including the dropped one");
                    if uri.contains("Ghost") {
                        Err(SecretSpecError::ProviderOperationFailed(
                            "[ERROR] \"Ghost\" isn't an item in this vault".to_string(),
                        ))
                    } else if uri.contains("API Key") {
                        Ok("alpha".to_string())
                    } else {
                        Ok("beta".to_string())
                    }
                }
            }
        }));

        let first = crate::config::NativeAddress {
            item: "API Key".to_string(),
            field: Some("password".to_string()),
            ..Default::default()
        };
        let ghost = crate::config::NativeAddress {
            item: "Ghost".to_string(),
            field: Some("credential".to_string()),
            ..Default::default()
        };
        let second = crate::config::NativeAddress {
            item: "Database".to_string(),
            field: Some("secret".to_string()),
            ..Default::default()
        };
        let results = provider
            .get_many(&[
                ("FIRST", Address::Native(&first)),
                ("GHOST", Address::Native(&ghost)),
                ("SECOND", Address::Native(&second)),
            ])
            .unwrap();

        let observed_calls = calls.lock().unwrap();
        assert_eq!(observed_calls.len(), 5, "inject, list, 3 reads");
        assert!(
            observed_calls[2..]
                .iter()
                .any(|(args, _)| args[2].contains("Ghost")),
            "an unresolvable vault listing must still individually read every ref, including Ghost"
        );
        drop(observed_calls);
        assert!(
            !results.contains_key("GHOST"),
            "missing item resolves as absent"
        );
        assert!(secret_matches(&results, "FIRST", "alpha"));
        assert!(secret_matches(&results, "SECOND", "beta"));
    }

    #[test]
    fn auth_error_on_item_list_fails_fast() {
        use std::sync::{Arc, Mutex};

        let calls = Arc::new(Mutex::new(Vec::<Vec<String>>::new()));
        let observed = Arc::clone(&calls);
        let mut provider = OnePasswordProvider::new(config("onepassword://Personal"));
        provider.command_override = Some(Arc::new(move |command, _stdin| {
            let args = command_args(command);
            let mut calls = observed.lock().unwrap();
            let call_index = calls.len();
            calls.push(args.clone());
            drop(calls);
            match call_index {
                0 => Err(SecretSpecError::ProviderOperationFailed(
                    "[ERROR] could not resolve item UUID for item Ghost: could not find item Ghost in vault abc".to_string(),
                )),
                1 => {
                    assert_eq!(args.first().map(String::as_str), Some("item"));
                    Err(SecretSpecError::ProviderOperationFailed(
                        "[ERROR] error initializing client: found no accounts for filter \"x\""
                            .to_string(),
                    ))
                }
                _ => panic!("no per-reference reads after an auth failure"),
            }
        }));

        let first = crate::config::NativeAddress {
            item: "API Key".to_string(),
            field: Some("password".to_string()),
            ..Default::default()
        };
        let ghost = crate::config::NativeAddress {
            item: "Ghost".to_string(),
            field: Some("credential".to_string()),
            ..Default::default()
        };
        let error = provider
            .get_many(&[
                ("FIRST", Address::Native(&first)),
                ("GHOST", Address::Native(&ghost)),
            ])
            .unwrap_err();

        assert!(error.to_string().contains("error initializing client"));
        assert_eq!(calls.lock().unwrap().len(), 2, "inject, item list");
    }

    #[test]
    fn auth_error_on_retry_inject_fails_fast() {
        use std::sync::{Arc, Mutex};

        let calls = Arc::new(Mutex::new(Vec::<(Vec<String>, Option<String>)>::new()));
        let observed = Arc::clone(&calls);
        let mut provider = OnePasswordProvider::new(config("onepassword://Personal"));
        provider.command_override = Some(Arc::new(move |command, stdin| {
            let args = command_args(command);
            let mut log = observed.lock().unwrap();
            let call_index = log.len();
            log.push((args.clone(), stdin.map(str::to_string)));
            drop(log);
            match call_index {
                0 => Err(SecretSpecError::ProviderOperationFailed(
                    "[ERROR] could not resolve item UUID for item Ghost: could not find item Ghost in vault abc".to_string(),
                )),
                1 => {
                    assert_eq!(args, ["item", "list", "--vault", "Personal", "--include-archive", "--format", "json"]);
                    Ok(r#"[{"id":"aaa111","title":"API Key"},{"id":"bbb222","title":"Database"}]"#.to_string())
                }
                2 => {
                    assert!(args.contains(&"inject".to_string()));
                    Err(SecretSpecError::ProviderOperationFailed(
                        "[ERROR] error initializing client: found no accounts for filter \"x\"".to_string(),
                    ))
                }
                _ => panic!("no calls after auth failure"),
            }
        }));

        let first = crate::config::NativeAddress {
            item: "API Key".to_string(),
            field: Some("password".to_string()),
            ..Default::default()
        };
        let ghost = crate::config::NativeAddress {
            item: "Ghost".to_string(),
            field: Some("credential".to_string()),
            ..Default::default()
        };
        let second = crate::config::NativeAddress {
            item: "Database".to_string(),
            field: Some("secret".to_string()),
            ..Default::default()
        };
        let error = provider
            .get_many(&[
                ("FIRST", Address::Native(&first)),
                ("GHOST", Address::Native(&ghost)),
                ("SECOND", Address::Native(&second)),
            ])
            .unwrap_err();

        assert!(error.to_string().contains("error initializing client"));
        assert_eq!(calls.lock().unwrap().len(), 3);
    }

    #[test]
    fn missing_item_check_matches_by_id() {
        use std::sync::{Arc, Mutex};

        let calls = Arc::new(Mutex::new(Vec::<Vec<String>>::new()));
        let observed = Arc::clone(&calls);
        let mut provider = OnePasswordProvider::new(config("onepassword://Personal"));
        provider.command_override = Some(Arc::new(move |command, _stdin| {
            let args = command_args(command);
            observed.lock().unwrap().push(args.clone());
            assert_eq!(
                args,
                [
                    "item",
                    "list",
                    "--vault",
                    "Personal",
                    "--include-archive",
                    "--format",
                    "json"
                ]
            );
            Ok(r#"[{"id":"aaa111","title":"Something Else"}]"#.to_string())
        }));

        let refs = vec![BatchRef {
            uri: "op://Personal/aaa111/password".to_string(),
            vault: "Personal".to_string(),
            item: "aaa111".to_string(),
        }];

        let flags = provider
            .flag_refs_with_existing_items(&refs)
            .unwrap()
            .unwrap();

        assert_eq!(
            flags,
            [true],
            "a ref whose item matches the listing entry's id (not its title) must be retained, not dropped"
        );
        assert_eq!(calls.lock().unwrap().len(), 1);
    }

    #[test]
    fn mixed_whole_items_and_field_refs_keep_both_batch_paths() {
        use std::sync::{Arc, Mutex};

        let calls = Arc::new(Mutex::new(Vec::<Vec<String>>::new()));
        let observed = Arc::clone(&calls);
        let mut provider = OnePasswordProvider::new(config("onepassword://Personal"));
        provider.command_override = Some(Arc::new(move |command, stdin| {
            let args = command_args(command);
            observed.lock().unwrap().push(args.clone());
            match args.as_slice() {
                [command, list, ..] if command == "item" && list == "list" => {
                    Ok(r#"[{"id":"whole-id","title":"Whole Item"}]"#.to_string())
                }
                [
                    command,
                    get,
                    stdin_arg,
                    vault_flag,
                    vault,
                    format_flag,
                    format,
                ] if command == "item"
                    && get == "get"
                    && stdin_arg == "-"
                    && vault_flag == "--vault"
                    && vault == "Personal"
                    && format_flag == "--format"
                    && format == "json" =>
                {
                    assert_eq!(stdin, Some(r#"[{"id":"whole-id"}]"#));
                    Ok(r#"{"id":"whole-id","fields":[{"id":"value","type":"STRING","label":"value","value":"whole value"}]}"#.to_string())
                }
                [command] if command == "inject" => Ok(stdin
                    .expect("inject stdin")
                    .replace("{{ op://Personal/Field One/password }}", "field one")
                    .replace("{{ op://Personal/Field Two/token }}", "field two")),
                _ => unreachable!("unexpected mocked command"),
            }
        }));

        let whole = crate::config::NativeAddress {
            item: "Whole Item".to_string(),
            ..Default::default()
        };
        let first = crate::config::NativeAddress {
            item: "Field One".to_string(),
            field: Some("password".to_string()),
            ..Default::default()
        };
        let second = crate::config::NativeAddress {
            item: "Field Two".to_string(),
            field: Some("token".to_string()),
            ..Default::default()
        };
        let results = provider
            .get_many(&[
                ("WHOLE", Address::Native(&whole)),
                ("FIRST", Address::Native(&first)),
                ("SECOND", Address::Native(&second)),
            ])
            .unwrap();

        let calls = calls.lock().unwrap();
        assert_eq!(calls.iter().filter(|args| args[0] == "inject").count(), 1);
        assert_eq!(
            calls
                .iter()
                .filter(|args| args.starts_with(&["item".to_string(), "list".to_string()]))
                .count(),
            1
        );
        assert_eq!(
            calls
                .iter()
                .filter(|args| args.starts_with(&["item".to_string(), "get".to_string()]))
                .count(),
            1
        );
        assert!(secret_matches(&results, "WHOLE", "whole value"));
        assert!(secret_matches(&results, "FIRST", "field one"));
        assert!(secret_matches(&results, "SECOND", "field two"));
    }

    #[test]
    fn whole_item_batch_uses_one_get_process_and_maps_results_by_id() {
        use std::sync::{Arc, Mutex};

        let listed = serde_json::Value::Array(
            (0..10)
                .map(|index| {
                    serde_json::json!({
                        "id": format!("item-{index}"),
                        "title": format!("Secret {index}"),
                    })
                })
                .collect(),
        )
        .to_string();
        // `op item get --format json` emits a stream of JSON documents. Use
        // reverse order to prove results are associated by item ID, not by the
        // order in which the CLI returns them.
        let fetched = (0..10)
            .rev()
            .map(|index| {
                serde_json::json!({
                    "id": format!("item-{index}"),
                    "fields": [{
                        "id": "value",
                        "type": if index % 2 == 0 { "STRING" } else { "CONCEALED" },
                        "label": "value",
                        "value": format!("value-{index}"),
                    }],
                })
                .to_string()
            })
            .collect::<String>();

        let calls = Arc::new(Mutex::new(Vec::<(Vec<String>, Option<String>)>::new()));
        let observed = Arc::clone(&calls);
        let mut provider = OnePasswordProvider::new(config("onepassword://Personal"));
        provider.command_override = Some(Arc::new(move |command, stdin| {
            let args = command_args(command);
            observed
                .lock()
                .unwrap()
                .push((args.clone(), stdin.map(str::to_string)));
            match args.as_slice() {
                [command, list, ..] if command == "item" && list == "list" => {
                    assert!(stdin.is_none());
                    Ok(listed.clone())
                }
                [
                    command,
                    get,
                    stdin_arg,
                    vault_flag,
                    vault,
                    format_flag,
                    format,
                ] if command == "item"
                    && get == "get"
                    && stdin_arg == "-"
                    && vault_flag == "--vault"
                    && vault == "Personal"
                    && format_flag == "--format"
                    && format == "json" =>
                {
                    assert!(stdin.is_some());
                    Ok(fetched.clone())
                }
                _ => unreachable!("unexpected mocked command"),
            }
        }));

        let names: Vec<String> = (0..10).map(|index| format!("SECRET_{index}")).collect();
        let addresses: Vec<crate::config::NativeAddress> = (0..10)
            .map(|index| crate::config::NativeAddress {
                item: format!("Secret {index}"),
                ..Default::default()
            })
            .collect();
        let requests: Vec<(&str, Address<'_>)> = names
            .iter()
            .zip(&addresses)
            .map(|(name, address)| (name.as_str(), Address::Native(address)))
            .collect();

        let results = provider.get_many(&requests).unwrap();

        let calls = calls.lock().unwrap();
        assert_eq!(calls.len(), 2, "one list process and one get process");
        assert_eq!(
            calls[1].0,
            [
                "item", "get", "-", "--vault", "Personal", "--format", "json"
            ]
        );
        let batch_input = calls[1].1.as_deref().expect("batch item IDs on stdin");
        let batch_input: Vec<serde_json::Value> = serde_json::from_str(batch_input).unwrap();
        assert_eq!(batch_input.len(), 10);
        for index in 0..10 {
            let item_id = format!("item-{index}");
            assert!(batch_input.iter().any(|entry| entry["id"] == item_id));
            assert!(secret_matches(
                &results,
                &format!("SECRET_{index}"),
                &format!("value-{index}")
            ));
        }
    }

    #[test]
    fn empty_batch_does_not_invoke_op() {
        use std::sync::Arc;

        let mut provider = OnePasswordProvider::new(config("onepassword://Personal"));
        provider.command_override = Some(Arc::new(|_, _| {
            panic!("empty batch must not invoke the command seam")
        }));

        assert!(provider.get_many(&[]).unwrap().is_empty());
    }

    /// A value that would be mangled or leaked by any argv or shell handling.
    /// It embeds [`EDIT_SENTINEL`] between its escape-requiring characters.
    const EDIT_SECRET: &str = "n3w=s3cr\"t\\ edit-sentinel-5d1c with spaces\nsecond line 🔐";

    /// A part of [`EDIT_SECRET`] that JSON, shell, and argv escaping all leave
    /// unchanged, so a leak of the secret in escaped form still contains it.
    const EDIT_SENTINEL: &str = "edit-sentinel-5d1c";

    /// One observed `op` invocation: its arguments, environment values, and
    /// stdin.
    #[derive(Debug)]
    struct EditCall {
        args: Vec<String>,
        env_values: Vec<String>,
        stdin: Option<String>,
    }

    /// A login item in the shape `op item get --format json` returns, with
    /// keys secretspec never models so the test can prove they round-trip.
    fn login_item_json() -> serde_json::Value {
        serde_json::json!({
            "id": "itemid0000000000000000000a",
            "title": "Postgres",
            "version": 7,
            "vault": { "id": "vaultid000000000000000000a", "name": "Infra" },
            "category": "LOGIN",
            "last_edited_by": "USERID",
            "created_at": "2026-01-01T00:00:00Z",
            "updated_at": "2026-02-01T00:00:00Z",
            "additional_information": "admin",
            "urls": [{ "primary": true, "href": "https://db.example" }],
            "tags": ["infra"],
            "sections": [
                { "id": "add more" },
                { "id": "sec-api", "label": "API" }
            ],
            "fields": [
                {
                    "id": "username",
                    "type": "STRING",
                    "purpose": "USERNAME",
                    "label": "username",
                    "value": "admin",
                    "reference": "op://Infra/Postgres/username"
                },
                {
                    "id": "password",
                    "type": "CONCEALED",
                    "purpose": "PASSWORD",
                    "label": "password",
                    "value": "old-password",
                    "entropy": 60.5,
                    "password_details": { "strength": "FANTASTIC" },
                    "reference": "op://Infra/Postgres/password"
                },
                {
                    "id": "fld-token",
                    "section": { "id": "sec-api", "label": "API" },
                    "type": "CONCEALED",
                    "label": "token",
                    "value": "old-token",
                    "reference": "op://Infra/Postgres/API/token"
                },
                {
                    "id": "fld-client",
                    "section": { "id": "sec-api" },
                    "type": "STRING",
                    "label": "client id",
                    "value": "client-123"
                }
            ]
        })
    }

    /// Installs an `op` stand-in that answers `item list` with `listing`,
    /// `item get` with `item`, and `item edit` with nothing, recording every
    /// call.
    fn edit_harness(
        provider: &mut OnePasswordProvider,
        listing: serde_json::Value,
        item: serde_json::Value,
    ) -> std::sync::Arc<std::sync::Mutex<Vec<EditCall>>> {
        use std::sync::{Arc, Mutex};

        let calls = Arc::new(Mutex::new(Vec::<EditCall>::new()));
        let observed = Arc::clone(&calls);
        provider.command_override = Some(Arc::new(move |command, stdin| {
            let args = command_args(command);
            let env_values = command
                .get_envs()
                .filter_map(|(_, value)| value.map(|v| v.to_string_lossy().into_owned()))
                .collect();
            observed.lock().unwrap().push(EditCall {
                args: args.clone(),
                env_values,
                stdin: stdin.map(str::to_string),
            });
            match (args[0].as_str(), args[1].as_str()) {
                ("item", "list") => Ok(listing.to_string()),
                ("item", "get") => Ok(item.to_string()),
                ("item", "edit") => Ok(String::new()),
                _ => panic!("unexpected op invocation: {args:?}"),
            }
        }));
        calls
    }

    /// No argument or environment value of any `op` invocation carries the
    /// secret, raw or escaped.
    fn assert_secret_off_command_lines(calls: &[EditCall]) {
        assert!(EDIT_SECRET.contains(EDIT_SENTINEL));
        for call in calls {
            for text in call.args.iter().chain(&call.env_values) {
                assert!(!text.contains(EDIT_SECRET), "secret leaked into {text:?}");
                assert!(
                    !text.contains(EDIT_SENTINEL),
                    "escaped secret leaked into {text:?}"
                );
                for line in EDIT_SECRET.lines() {
                    assert!(!text.contains(line), "secret fragment leaked into {text:?}");
                }
            }
        }
    }

    fn edit_stdin(call: &EditCall) -> serde_json::Value {
        serde_json::from_str(call.stdin.as_deref().expect("edited item on stdin")).unwrap()
    }

    fn set_ref(
        provider: &OnePasswordProvider,
        section: Option<&str>,
        field: Option<&str>,
    ) -> Result<()> {
        let addr = crate::config::NativeAddress {
            item: "Postgres".into(),
            section: section.map(str::to_string),
            field: field.map(str::to_string),
            ..Default::default()
        };
        provider.set(
            Address::Native(&addr),
            &SecretBytes::from_utf8(EDIT_SECRET.to_string()),
        )
    }

    /// The expected read and edit invocations of a reference write.
    fn assert_reference_edit_calls(calls: &[EditCall]) {
        assert_eq!(calls.len(), 2);
        assert_eq!(
            calls[0].args,
            [
                "item", "get", "Postgres", "--vault", "Infra", "--format", "json"
            ]
        );
        assert!(calls[0].stdin.is_none());
        assert_eq!(
            calls[1].args,
            [
                "item",
                "edit",
                "itemid0000000000000000000a",
                "--vault",
                "Infra"
            ]
        );
        assert_secret_off_command_lines(calls);
    }

    #[test]
    fn reference_write_pipes_whole_item_with_only_the_target_value_changed() {
        let mut provider = OnePasswordProvider::new(config("onepassword://Infra"));
        let calls = edit_harness(&mut provider, serde_json::json!([]), login_item_json());

        set_ref(&provider, Some("API"), Some("token")).unwrap();

        let calls = calls.lock().unwrap();
        assert_reference_edit_calls(&calls);
        let mut expected = login_item_json();
        expected["fields"][2]["value"] = EDIT_SECRET.into();
        assert_eq!(edit_stdin(&calls[1]), expected);
    }

    #[test]
    fn reference_write_matches_fields_and_sections_by_id_or_section_table_label() {
        // Field and section named by id.
        let mut provider = OnePasswordProvider::new(config("onepassword://Infra"));
        let calls = edit_harness(&mut provider, serde_json::json!([]), login_item_json());
        set_ref(&provider, Some("sec-api"), Some("fld-client")).unwrap();
        let calls = calls.lock().unwrap();
        assert_reference_edit_calls(&calls);
        let mut expected = login_item_json();
        expected["fields"][3]["value"] = EDIT_SECRET.into();
        assert_eq!(edit_stdin(&calls[1]), expected);
        drop(calls);

        // The field's `section` object carries only an id; the section's
        // label comes from the item's `sections` table.
        let calls = edit_harness(&mut provider, serde_json::json!([]), login_item_json());
        set_ref(&provider, Some("API"), Some("client id")).unwrap();
        let calls = calls.lock().unwrap();
        assert_reference_edit_calls(&calls);
        assert_eq!(edit_stdin(&calls[1]), expected);
        drop(calls);

        // Without a section, a built-in field matches by id.
        let calls = edit_harness(&mut provider, serde_json::json!([]), login_item_json());
        set_ref(&provider, None, Some("password")).unwrap();
        let calls = calls.lock().unwrap();
        assert_reference_edit_calls(&calls);
        let mut expected = login_item_json();
        expected["fields"][1]["value"] = EDIT_SECRET.into();
        assert_eq!(edit_stdin(&calls[1]), expected);
    }

    #[test]
    fn reference_write_appends_a_missing_field_to_an_existing_section() {
        let mut provider = OnePasswordProvider::new(config("onepassword://Infra"));
        let calls = edit_harness(&mut provider, serde_json::json!([]), login_item_json());

        set_ref(&provider, Some("API"), Some("webhook secret")).unwrap();

        let calls = calls.lock().unwrap();
        assert_reference_edit_calls(&calls);
        let mut expected = login_item_json();
        expected["fields"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({
                "section": { "id": "sec-api", "label": "API" },
                "type": "STRING",
                "label": "webhook secret",
                "value": EDIT_SECRET
            }));
        assert_eq!(edit_stdin(&calls[1]), expected);
    }

    #[test]
    fn reference_write_appends_a_missing_section_and_field() {
        let mut provider = OnePasswordProvider::new(config("onepassword://Infra"));
        let calls = edit_harness(&mut provider, serde_json::json!([]), login_item_json());

        set_ref(&provider, Some("Replica"), Some("password")).unwrap();

        let calls = calls.lock().unwrap();
        assert_reference_edit_calls(&calls);
        let edited = edit_stdin(&calls[1]);
        let new_section = &edited["sections"][2];
        let section_id = new_section["id"].as_str().expect("new section id");
        assert!(!section_id.is_empty());
        assert_eq!(
            *new_section,
            serde_json::json!({ "id": section_id, "label": "Replica" })
        );

        let mut expected = login_item_json();
        expected["sections"]
            .as_array_mut()
            .unwrap()
            .push(new_section.clone());
        expected["fields"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({
                "section": { "id": section_id, "label": "Replica" },
                "type": "STRING",
                "label": "password",
                "value": EDIT_SECRET
            }));
        assert_eq!(edited, expected);
        // The appended section is declared, so `op` keeps the new field.
        ensure_field_sections_declared(&edited, "Postgres").unwrap();
    }

    #[test]
    fn whole_item_reference_write_appends_a_missing_value_field() {
        // An item with no `sections` key. Its sectioned fields go too: an
        // item holding fields in undeclared sections is refused.
        let mut item = login_item_json();
        item.as_object_mut().unwrap().remove("sections");
        item["fields"]
            .as_array_mut()
            .unwrap()
            .retain(|field| field.get("section").is_none());
        let mut provider = OnePasswordProvider::new(config("onepassword://Infra"));
        let calls = edit_harness(&mut provider, serde_json::json!([]), item.clone());

        set_ref(&provider, None, None).unwrap();

        let calls = calls.lock().unwrap();
        assert_reference_edit_calls(&calls);
        let mut expected = item;
        expected["fields"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({
                "type": "STRING",
                "label": "value",
                "value": EDIT_SECRET
            }));
        assert_eq!(edit_stdin(&calls[1]), expected);
    }

    /// Adds a `Database` section and, in it, a field with `label` and
    /// `value`.
    fn push_database_field(item: &mut serde_json::Value, label: &str, value: &str) {
        let sections = item["sections"].as_array_mut().unwrap();
        if !sections.iter().any(|s| s["id"] == "sec-db") {
            sections.push(serde_json::json!({ "id": "sec-db", "label": "Database" }));
        }
        item["fields"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({
                "id": format!("fld-db-{label}"),
                "section": { "id": "sec-db", "label": "Database" },
                "type": "CONCEALED",
                "label": label,
                "value": value
            }));
    }

    #[test]
    fn reference_write_without_a_section_prefers_the_top_level_field() {
        // A built-in field shadowed by a sectioned custom field of the same
        // name: `password` with no section writes the built-in, as the
        // `password=<v>` assignment did.
        let mut item = login_item_json();
        push_database_field(&mut item, "password", "db-password");
        let mut provider = OnePasswordProvider::new(config("onepassword://Infra"));
        let calls = edit_harness(&mut provider, serde_json::json!([]), item.clone());
        set_ref(&provider, None, Some("password")).unwrap();
        let calls = calls.lock().unwrap();
        assert_reference_edit_calls(&calls);
        let mut expected = item;
        expected["fields"][1]["value"] = EDIT_SECRET.into();
        assert_eq!(edit_stdin(&calls[1]), expected);
        drop(calls);

        // A top-level custom field shadowed the same way.
        let mut item = login_item_json();
        item["fields"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({
                "id": "fld-region", "type": "STRING", "label": "region", "value": "us"
            }));
        push_database_field(&mut item, "region", "eu");
        let calls = edit_harness(&mut provider, serde_json::json!([]), item.clone());
        set_ref(&provider, None, Some("region")).unwrap();
        let calls = calls.lock().unwrap();
        assert_reference_edit_calls(&calls);
        let mut expected = item;
        expected["fields"][4]["value"] = EDIT_SECRET.into();
        assert_eq!(edit_stdin(&calls[1]), expected);
    }

    /// An explicit field named `value` is read through `op read` at that
    /// field, so the convention read's choice does not constrain its write:
    /// here the convention read would fall back to `password`, and the write
    /// still goes to the field whose id is `value`.
    #[test]
    fn reference_write_to_an_explicit_value_field_is_not_held_to_the_convention_read() {
        let mut item = login_item_json();
        item["fields"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({
                "id": "value", "type": "STRING", "label": "custom", "value": "old"
            }));
        let last = item["fields"].as_array().unwrap().len() - 1;
        let mut provider = OnePasswordProvider::new(config("onepassword://Infra"));
        let calls = edit_harness(&mut provider, serde_json::json!([]), item.clone());

        set_ref(&provider, None, Some("value")).unwrap();

        let calls = calls.lock().unwrap();
        assert_reference_edit_calls(&calls);
        let mut expected = item;
        expected["fields"][last]["value"] = EDIT_SECRET.into();
        assert_eq!(edit_stdin(&calls[1]), expected);
    }

    #[test]
    fn reference_write_without_a_section_falls_back_to_a_sectioned_field() {
        let mut provider = OnePasswordProvider::new(config("onepassword://Infra"));
        let calls = edit_harness(&mut provider, serde_json::json!([]), login_item_json());

        set_ref(&provider, None, Some("token")).unwrap();

        let calls = calls.lock().unwrap();
        assert_reference_edit_calls(&calls);
        let mut expected = login_item_json();
        expected["fields"][2]["value"] = EDIT_SECRET.into();
        assert_eq!(edit_stdin(&calls[1]), expected);
    }

    #[test]
    fn reference_write_refuses_ambiguous_fields_without_editing() {
        let top_level_token = |id: &str, value: &str| {
            serde_json::json!({
                "id": id,
                "type": "CONCEALED",
                "label": "token",
                "value": value
            })
        };
        // Two top-level fields share the name; the sectioned `token` does
        // not join their tier.
        let mut two_top_level = login_item_json();
        let fields = two_top_level["fields"].as_array_mut().unwrap();
        fields.push(top_level_token("fld-token-2", "other-token"));
        fields.push(top_level_token("fld-token-3", "third-token"));
        // No top-level field has the name, and two sectioned fields do.
        let mut two_sectioned = login_item_json();
        push_database_field(&mut two_sectioned, "token", "db-token");

        for item in [two_top_level, two_sectioned] {
            let mut provider = OnePasswordProvider::new(config("onepassword://Infra"));
            let calls = edit_harness(&mut provider, serde_json::json!([]), item);

            let error = set_ref(&provider, None, Some("token"))
                .unwrap_err()
                .to_string();

            let calls = calls.lock().unwrap();
            assert_eq!(calls.len(), 1, "no edit may run: {:?}", calls[0].args);
            assert_eq!(calls[0].args[1], "get");
            assert_secret_off_command_lines(&calls);
            assert!(error.contains("2 fields matching field 'token'"), "{error}");
            for secret in [
                EDIT_SECRET,
                EDIT_SENTINEL,
                "old-token",
                "other-token",
                "third-token",
                "db-token",
                "old-password",
            ] {
                assert!(!error.contains(secret), "{error}");
            }
        }
    }

    #[test]
    fn reference_write_matches_labels_ignoring_case() {
        // `op` 2.34.0 edited the field labelled `CaseField` for the
        // assignment `casefield=<v>` instead of adding a field.
        let mut item = login_item_json();
        item["fields"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({
                "id": "fld-c1", "type": "STRING", "label": "CaseField", "value": "old-case"
            }));
        let mut provider = OnePasswordProvider::new(config("onepassword://Infra"));
        let calls = edit_harness(&mut provider, serde_json::json!([]), item.clone());
        set_ref(&provider, None, Some("casefield")).unwrap();
        let calls = calls.lock().unwrap();
        assert_reference_edit_calls(&calls);
        let mut expected = item;
        expected["fields"][4]["value"] = EDIT_SECRET.into();
        assert_eq!(edit_stdin(&calls[1]), expected);
        drop(calls);

        // Section labels match without case too, both in the field's own
        // `section` object and through the item's `sections` table.
        for (section, field, index) in [("api", "TOKEN", 2), ("aPi", "Client ID", 3)] {
            let calls = edit_harness(&mut provider, serde_json::json!([]), login_item_json());
            set_ref(&provider, Some(section), Some(field)).unwrap();
            let calls = calls.lock().unwrap();
            assert_reference_edit_calls(&calls);
            let mut expected = login_item_json();
            expected["fields"][index]["value"] = EDIT_SECRET.into();
            assert_eq!(edit_stdin(&calls[1]), expected);
        }
    }

    #[test]
    fn reference_write_refuses_labels_differing_only_in_case() {
        let mut item = login_item_json();
        let fields = item["fields"].as_array_mut().unwrap();
        for (id, label, value) in [
            ("fld-r1", "Region", "region-one"),
            ("fld-r2", "REGION", "region-two"),
        ] {
            fields.push(serde_json::json!({
                "id": id, "type": "CONCEALED", "label": label, "value": value
            }));
        }
        let mut provider = OnePasswordProvider::new(config("onepassword://Infra"));
        let calls = edit_harness(&mut provider, serde_json::json!([]), item);

        let error = set_ref(&provider, None, Some("region"))
            .unwrap_err()
            .to_string();

        let calls = calls.lock().unwrap();
        assert_eq!(calls.len(), 1, "no edit may run: {:?}", calls[0].args);
        assert_secret_off_command_lines(&calls);
        assert!(
            error.contains("2 fields matching field 'region'"),
            "{error}"
        );
        for secret in [EDIT_SECRET, EDIT_SENTINEL, "region-one", "region-two"] {
            assert!(!error.contains(secret), "{error}");
        }
    }

    #[test]
    fn reference_write_matches_ids_exactly() {
        // `FLD-TOKEN` is not the id `fld-token`, and no label matches it, so
        // a new top-level field is appended and `fld-token` keeps its value.
        let mut provider = OnePasswordProvider::new(config("onepassword://Infra"));
        let calls = edit_harness(&mut provider, serde_json::json!([]), login_item_json());
        set_ref(&provider, None, Some("FLD-TOKEN")).unwrap();
        let calls = calls.lock().unwrap();
        assert_reference_edit_calls(&calls);
        let mut expected = login_item_json();
        expected["fields"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({
                "type": "STRING",
                "label": "FLD-TOKEN",
                "value": EDIT_SECRET
            }));
        assert_eq!(edit_stdin(&calls[1]), expected);
    }

    /// Adds a field that sits in the app's unlabeled `add more` section.
    fn push_add_more_field(item: &mut serde_json::Value) {
        item["fields"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({
                "id": "fld-extra",
                "section": { "id": "add more" },
                "type": "CONCEALED",
                "label": "extra",
                "value": "extra-secret"
            }));
    }

    #[test]
    fn reference_write_refuses_an_item_with_an_undeclared_field_section() {
        // `op` 2.34.0 accepted a piped edit holding a field in section
        // `add more` that `sections` did not declare, and dropped the field.
        let mut item = login_item_json();
        item["sections"]
            .as_array_mut()
            .unwrap()
            .retain(|section| section["id"] != "add more");
        push_add_more_field(&mut item);
        let mut provider = OnePasswordProvider::new(config("onepassword://Infra"));
        let calls = edit_harness(&mut provider, serde_json::json!([]), item);

        let error = set_ref(&provider, None, Some("password"))
            .unwrap_err()
            .to_string();

        let calls = calls.lock().unwrap();
        assert_eq!(calls.len(), 1, "no edit may run: {:?}", calls[0].args);
        assert_eq!(calls[0].args[1], "get");
        assert_secret_off_command_lines(&calls);
        assert!(
            error.contains("1Password item 'Postgres' has a field in section 'add more'"),
            "{error}"
        );
        for secret in [
            EDIT_SECRET,
            EDIT_SENTINEL,
            "extra-secret",
            "old-password",
            "old-token",
            "client-123",
        ] {
            assert!(!error.contains(secret), "{error}");
        }
    }

    #[test]
    fn reference_write_refuses_to_append_to_a_declared_section_without_an_id() {
        // The fetched item passes the section check, but a field appended to
        // `Database` could name that section only by label, which `op` is
        // assumed to drop.
        let item = serde_json::json!({
            "id": "I",
            "sections": [{ "label": "Database" }],
            "fields": []
        });
        let mut provider = OnePasswordProvider::new(config("onepassword://Infra"));
        let calls = edit_harness(&mut provider, serde_json::json!([]), item);

        let error = set_ref(&provider, Some("Database"), Some("password"))
            .unwrap_err()
            .to_string();

        let calls = calls.lock().unwrap();
        assert_eq!(calls.len(), 1, "no edit may run: {:?}", calls[0].args);
        assert_eq!(calls[0].args[1], "get");
        assert_secret_off_command_lines(&calls);
        assert!(
            error.contains("1Password item 'Postgres' declares section 'Database' without an id"),
            "{error}"
        );
        assert!(!error.contains(EDIT_SECRET), "{error}");
        assert!(!error.contains(EDIT_SENTINEL), "{error}");
    }

    #[test]
    fn reference_write_edits_an_item_whose_field_sections_are_all_declared() {
        // `login_item_json` declares `add more`.
        let mut item = login_item_json();
        push_add_more_field(&mut item);
        let mut provider = OnePasswordProvider::new(config("onepassword://Infra"));
        let calls = edit_harness(&mut provider, serde_json::json!([]), item.clone());

        set_ref(&provider, None, Some("password")).unwrap();

        let calls = calls.lock().unwrap();
        assert_reference_edit_calls(&calls);
        let mut expected = item;
        expected["fields"][1]["value"] = EDIT_SECRET.into();
        assert_eq!(edit_stdin(&calls[1]), expected);
    }

    #[test]
    fn edit_passes_the_service_account_token_but_never_the_secret_in_the_environment() {
        const TOKEN: &str = "ops_edit_test_token";
        let mut provider = OnePasswordProvider::new(config("onepassword://Infra"));
        provider.with_credentials(ProviderCredentials::from([(
            SERVICE_ACCOUNT_TOKEN.into(),
            SecretBytes::from_slice(TOKEN.as_bytes()),
        )]));
        let calls = edit_harness(&mut provider, serde_json::json!([]), login_item_json());

        set_ref(&provider, Some("API"), Some("token")).unwrap();

        let calls = calls.lock().unwrap();
        // Also checks that no environment value carries the secret.
        assert_reference_edit_calls(&calls);
        for call in calls.iter() {
            assert_eq!(call.env_values, [TOKEN], "{:?}", call.args);
        }
    }

    #[test]
    fn edit_errors_never_quote_the_item_json() {
        use std::sync::Arc;

        let mut provider = OnePasswordProvider::new(config("onepassword://Infra"));
        let calls = Arc::new(std::sync::Mutex::new(0usize));
        let observed = Arc::clone(&calls);
        provider.command_override = Some(Arc::new(move |command, _stdin| {
            *observed.lock().unwrap() += 1;
            assert_eq!(command_args(command)[1], "get", "only the read may run");
            // Truncated mid-string, so a parser that quoted its input would
            // quote the neighbouring secret.
            Ok(r#"{"id":"itemid","fields":[{"id":"password","value":"old-secret-value"#.into())
        }));
        let error = set_ref(&provider, None, Some("password"))
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("malformed JSON for item 'Postgres'"),
            "{error}"
        );
        assert!(!error.contains("old-secret-value"), "{error}");

        provider.command_override = Some(Arc::new(|_, _| {
            Ok(
                r#"{"title":"Postgres","fields":[{"id":"password","value":"old-secret-value"}]}"#
                    .into(),
            )
        }));
        let error = set_ref(&provider, None, Some("password"))
            .unwrap_err()
            .to_string();
        assert!(error.contains("without an id"), "{error}");
        assert!(!error.contains("old-secret-value"), "{error}");
        assert_eq!(*calls.lock().unwrap(), 1);
    }

    /// A secretspec-created convention item, as `op item get` returns it.
    fn convention_item_json(value_field: serde_json::Value) -> serde_json::Value {
        serde_json::json!({
            "id": "convid00000000000000000000",
            "title": "secretspec/app/default/API_KEY",
            "version": 2,
            "vault": { "id": "vaultid000000000000000000b", "name": "Personal" },
            "category": "SECURE_NOTE",
            "tags": ["automated", "app"],
            "fields": [
                {
                    "id": "notesPlain",
                    "type": "STRING",
                    "purpose": "NOTES",
                    "label": "notesPlain",
                    "reference": "op://Personal/secretspec/app/default/API_KEY/notesPlain"
                },
                { "id": "fld-project", "type": "STRING", "label": "project", "value": "app" },
                { "id": "fld-key", "type": "STRING", "label": "key", "value": "API_KEY" },
                value_field
            ]
        })
    }

    fn set_convention(provider: &OnePasswordProvider) -> Result<()> {
        provider.set(
            Address::Convention {
                project: "app",
                profile: "default",
                key: "API_KEY",
            },
            &SecretBytes::from_utf8(EDIT_SECRET.to_string()),
        )
    }

    /// The expected list, read, and edit invocations of a convention write.
    fn assert_convention_edit_calls(calls: &[EditCall]) {
        assert_eq!(calls.len(), 3);
        assert_eq!(
            calls[0].args,
            ["item", "list", "--vault", "Personal", "--format", "json"]
        );
        assert_eq!(
            calls[1].args,
            [
                "item",
                "get",
                "convid00000000000000000000",
                "--vault",
                "Personal",
                "--format",
                "json"
            ]
        );
        assert_eq!(
            calls[2].args,
            [
                "item",
                "edit",
                "convid00000000000000000000",
                "--vault",
                "Personal"
            ]
        );
        assert_secret_off_command_lines(calls);
    }

    fn convention_listing() -> serde_json::Value {
        serde_json::json!([
            { "id": "otherid0000000000000000000", "title": "secretspec/app/default/OTHER" },
            { "id": "convid00000000000000000000", "title": "secretspec/app/default/API_KEY" }
        ])
    }

    #[test]
    fn convention_write_to_an_existing_item_pipes_the_edit_by_item_id() {
        let value_field = serde_json::json!({
            "id": "fld-value", "type": "STRING", "label": "value", "value": "old-value"
        });
        let mut provider = OnePasswordProvider::new(config("onepassword://Personal"));
        let calls = edit_harness(
            &mut provider,
            convention_listing(),
            convention_item_json(value_field),
        );

        set_convention(&provider).unwrap();

        let calls = calls.lock().unwrap();
        assert_convention_edit_calls(&calls);
        let mut expected = convention_item_json(serde_json::json!({
            "id": "fld-value", "type": "STRING", "label": "value", "value": "old-value"
        }));
        expected["fields"][3]["value"] = EDIT_SECRET.into();
        assert_eq!(edit_stdin(&calls[2]), expected);
    }

    #[test]
    fn convention_write_matches_the_value_field_by_id() {
        let value_field = serde_json::json!({
            "id": "value", "type": "CONCEALED", "label": "secret", "value": "old-value"
        });
        let mut provider = OnePasswordProvider::new(config("onepassword://Personal"));
        let calls = edit_harness(
            &mut provider,
            convention_listing(),
            convention_item_json(value_field.clone()),
        );

        set_convention(&provider).unwrap();

        let calls = calls.lock().unwrap();
        assert_convention_edit_calls(&calls);
        let mut expected = convention_item_json(value_field);
        expected["fields"][3]["value"] = EDIT_SECRET.into();
        assert_eq!(edit_stdin(&calls[2]), expected);
    }

    #[test]
    fn convention_write_appends_a_missing_value_field() {
        let unrelated = serde_json::json!({
            "id": "fld-note", "type": "STRING", "label": "note", "value": "keep me"
        });
        let mut provider = OnePasswordProvider::new(config("onepassword://Personal"));
        let calls = edit_harness(
            &mut provider,
            convention_listing(),
            convention_item_json(unrelated.clone()),
        );

        set_convention(&provider).unwrap();

        let calls = calls.lock().unwrap();
        assert_convention_edit_calls(&calls);
        let mut expected = convention_item_json(unrelated);
        expected["fields"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({
                "type": "STRING",
                "label": "value",
                "value": EDIT_SECRET
            }));
        assert_eq!(edit_stdin(&calls[2]), expected);
    }

    /// The read takes the first field labelled exactly `value`, in any
    /// section; the write prefers a top-level match. Where they differ the
    /// write is refused before any edit, so an acknowledged write is always
    /// the one the next read returns.
    #[test]
    fn convention_write_refuses_an_item_whose_read_and_write_fields_differ() {
        let mut item = convention_item_json(serde_json::json!({
            "id": "fld-sectioned",
            "section": { "id": "sec-a", "label": "A" },
            "type": "STRING",
            "label": "value",
            "value": "same-document"
        }));
        item["sections"] = serde_json::json!([{ "id": "sec-a", "label": "A" }]);
        item["fields"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({
                "id": "fld-top", "type": "STRING", "label": "value", "value": "same-document"
            }));
        let mut provider = OnePasswordProvider::new(config("onepassword://Personal"));
        let calls = edit_harness(&mut provider, convention_listing(), item);

        let error = set_convention(&provider).unwrap_err().to_string();

        assert!(
            error.contains("would be read from field 3 but written to field 4"),
            "{error}"
        );
        let calls = calls.lock().unwrap();
        // Listed and read, never edited.
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[1].args[..2], ["item", "get"]);
        assert_secret_off_command_lines(&calls);
    }

    /// The same two fields the other way round agree: the read and the
    /// write both take the top-level one, so the write goes ahead.
    #[test]
    fn convention_write_proceeds_when_the_read_and_write_fields_agree() {
        let mut item = convention_item_json(serde_json::json!({
            "id": "fld-top", "type": "STRING", "label": "value", "value": "old-value"
        }));
        item["sections"] = serde_json::json!([{ "id": "sec-a", "label": "A" }]);
        item["fields"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({
                "id": "fld-sectioned",
                "section": { "id": "sec-a", "label": "A" },
                "type": "STRING",
                "label": "value",
                "value": "other"
            }));
        let mut provider = OnePasswordProvider::new(config("onepassword://Personal"));
        let calls = edit_harness(&mut provider, convention_listing(), item.clone());

        set_convention(&provider).unwrap();

        let calls = calls.lock().unwrap();
        assert_convention_edit_calls(&calls);
        let mut expected = item;
        expected["fields"][3]["value"] = EDIT_SECRET.into();
        assert_eq!(edit_stdin(&calls[2]), expected);
    }

    #[test]
    fn convention_write_for_a_new_item_still_creates_it_from_stdin() {
        use std::sync::Arc;

        let mut provider = OnePasswordProvider::new(config("onepassword://Personal"));
        let calls = edit_harness(&mut provider, serde_json::json!([]), serde_json::json!({}));
        // `item create` is not answered by the harness's match, so route it.
        let recorded = Arc::clone(&calls);
        let inner = provider.command_override.take().unwrap();
        provider.command_override = Some(Arc::new(move |command, stdin| {
            if command_args(command)[1] == "create" {
                recorded.lock().unwrap().push(EditCall {
                    args: command_args(command),
                    env_values: Vec::new(),
                    stdin: stdin.map(str::to_string),
                });
                return Ok(String::new());
            }
            inner(command, stdin)
        }));

        set_convention(&provider).unwrap();

        let calls = calls.lock().unwrap();
        assert_eq!(calls.len(), 2);
        assert_eq!(
            calls[1].args,
            ["item", "create", "--vault", "Personal", "-"]
        );
        assert_secret_off_command_lines(&calls);
        let created = edit_stdin(&calls[1]);
        assert_eq!(created["fields"][2]["label"], "value");
        assert_eq!(created["fields"][2]["value"], EDIT_SECRET);
    }

    // ---------------------------------------------------------------------
    // Fake-`op` CLI harness: the command seam above bypasses the preflight
    // guard, so these tests instead build the provider from its URI (which
    // wraps it in the guard, as every real fetch is) and spawn the shell shim
    // in tests/fixtures/op-shim.sh, counting the `op` calls it records.
    // Unix-only, like the fake-`bw` harness: the shim is a shell script.
    // ---------------------------------------------------------------------

    /// 1Password IDs, as a `ref` pinned by ID rather than by name carries them.
    #[cfg(unix)]
    const VAULT_ID: &str = "7hbx3kcpzvgnwlq5aa2rfuyxme";
    #[cfg(unix)]
    const ITEM_ID: &str = "q4m2ly6jz5c7dxw3nhbrsvtpea";

    #[cfg(unix)]
    const PROBE_CALL: &str = "argv: <vault> <list> <--format> <json>";

    #[cfg(unix)]
    const INJECT_CALL: &str = "argv: <inject>";

    #[cfg(unix)]
    fn read_call() -> String {
        field_read_call("password")
    }

    #[cfg(unix)]
    fn field_read_call(field: &str) -> String {
        format!("argv: <read> <--no-newline> <op://{VAULT_ID}/{ITEM_ID}/{field}>")
    }

    #[cfg(unix)]
    fn item_list_call() -> String {
        format!("argv: <item> <list> <--vault> <{VAULT_ID}> <--include-archive> <--format> <json>")
    }

    /// The diagnostic `op` printed once a service account token's request
    /// budget ran out.
    #[cfg(unix)]
    const RATE_LIMITED_STDERR: &str = "[ERROR] 2026/09/26 17:16:43 Too many requests. Your client \
                                       has been rate-limited. Try again in 55 seconds\n";

    /// The ID-pinned reference to `field` of the test item.
    #[cfg(unix)]
    fn pinned_ref(field: &str) -> crate::config::NativeAddress {
        crate::config::NativeAddress {
            item: ITEM_ID.to_string(),
            field: Some(field.to_string()),
            vault: Some(VAULT_ID.to_string()),
            ..Default::default()
        }
    }

    /// Values for `OP_CONNECT_HOST` and `OP_CONNECT_TOKEN`, in that order.
    #[cfg(unix)]
    type Connect<'a> = [Option<&'a str>; 2];

    #[cfg(unix)]
    const NO_CONNECT: Connect<'static> = [None, None];

    /// A configured Connect server (never contacted: the shim answers).
    #[cfg(unix)]
    const CONNECT: Connect<'static> =
        [Some("http://connect.test:8080"), Some("connect_test_token")];

    /// A disposable fake `op` CLI: the shim script plus the invocation log and
    /// failure files it keeps beside itself.
    #[cfg(unix)]
    struct FakeOp {
        dir: tempfile::TempDir,
    }

    #[cfg(unix)]
    impl FakeOp {
        fn new() -> Self {
            use std::os::unix::fs::PermissionsExt;

            let dir = tempfile::tempdir().unwrap();
            let op = dir.path().join("op");
            let script = include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../tests/fixtures/op-shim.sh"
            ));
            std::fs::write(&op, script).unwrap();
            std::fs::set_permissions(&op, std::fs::Permissions::from_mode(0o755)).unwrap();
            Self { dir }
        }

        /// Makes every `op <subcommand> ...` call exit 1 with this stderr.
        fn fail(&self, subcommand: &str, stderr: &str) {
            std::fs::write(self.dir.path().join(format!("{subcommand}.stderr")), stderr).unwrap();
        }

        /// Every recorded call, in order, as the shim's `argv:` log lines.
        fn invocations(&self) -> Vec<String> {
            std::fs::read_to_string(self.dir.path().join("invocations.log"))
                .unwrap_or_default()
                .lines()
                .map(str::to_string)
                .collect()
        }

        /// Runs `operation` on the provider built from its URI, as every real
        /// fetch builds it, with `OP_SERVICE_ACCOUNT_TOKEN` set to `token` and
        /// `OP_CONNECT_HOST` and `OP_CONNECT_TOKEN` to `connect` (each removed
        /// when `None`), so no test sees ambient values.
        fn with_provider<T>(
            &self,
            token: Option<&str>,
            [connect_host, connect_token]: Connect,
            operation: impl FnOnce(&dyn Provider) -> Result<T>,
        ) -> Result<T> {
            use crate::tests::EnvVarGuard;

            let set_or_remove = |key, value: Option<&str>| match value {
                Some(value) => EnvVarGuard::set(key, value),
                None => EnvVarGuard::remove(key),
            };
            let _lock = crate::tests::scrub_resolution_env();
            let _op = EnvVarGuard::set("SECRETSPEC_OPCLI_PATH", self.dir.path().join("op"));
            let _token = set_or_remove(OP_SERVICE_ACCOUNT_TOKEN_ENV, token);
            let _connect_host = set_or_remove(OP_CONNECT_HOST_ENV, connect_host);
            let _connect_token = set_or_remove(OP_CONNECT_TOKEN_ENV, connect_token);
            CONNECT_ENV_IN_TEST.with(|in_test| in_test.set(true));
            let provider = Box::<dyn Provider>::try_from("onepassword://Personal");
            CONNECT_ENV_IN_TEST.with(|in_test| in_test.set(false));
            operation(provider?.as_ref())
        }

        /// Fetches the ID-pinned reference the way `secretspec get` does.
        fn get(&self, token: Option<&str>) -> Result<Option<SecretBytes>> {
            self.get_with_connect(token, NO_CONNECT)
        }

        /// [`Self::get`] with the Connect variables set to `connect`.
        fn get_with_connect(
            &self,
            token: Option<&str>,
            connect: Connect,
        ) -> Result<Option<SecretBytes>> {
            self.with_provider(token, connect, |provider| {
                provider.get(Address::Native(&pinned_ref("password")))
            })
        }

        /// Fetches the ID-pinned reference to each of `fields` in one batch,
        /// keyed by field name.
        fn get_many(
            &self,
            token: Option<&str>,
            fields: &[&str],
        ) -> Result<HashMap<String, SecretBytes>> {
            let refs: Vec<_> = fields.iter().map(|field| pinned_ref(field)).collect();
            let requests: Vec<_> = fields
                .iter()
                .copied()
                .zip(refs.iter().map(Address::Native))
                .collect();
            self.with_provider(token, NO_CONNECT, |provider| provider.get_many(&requests))
        }
    }

    #[cfg(unix)]
    #[test]
    fn service_account_token_reads_an_id_reference_with_one_op_call() {
        let fake = FakeOp::new();

        let value = fake.get(Some("ops_test_token")).unwrap().unwrap();

        assert_eq!(value.expose_secret(), b"shim-secret");
        assert_eq!(fake.invocations(), [read_call()]);
    }

    #[cfg(unix)]
    #[test]
    fn without_service_account_token_the_auth_probe_still_runs() {
        // An empty variable is no token: `op` falls back to its own signin.
        for token in [None, Some("")] {
            let fake = FakeOp::new();

            let value = fake.get(token).unwrap().unwrap();

            assert_eq!(value.expose_secret(), b"shim-secret");
            assert_eq!(fake.invocations(), [PROBE_CALL.to_string(), read_call()]);
        }
    }

    #[cfg(unix)]
    #[test]
    fn connect_server_reads_an_id_reference_without_the_auth_probe() {
        let fake = FakeOp::new();

        let value = fake.get_with_connect(None, CONNECT).unwrap().unwrap();

        assert_eq!(value.expose_secret(), b"shim-secret");
        assert_eq!(fake.invocations(), [read_call()]);
    }

    #[cfg(unix)]
    #[test]
    fn without_both_connect_variables_the_auth_probe_still_runs() {
        // `op` uses Connect only when both variables are set; an empty one counts as unset.
        let [host, token] = CONNECT;
        for connect in [
            [host, None],
            [None, token],
            [host, Some("")],
            [Some(""), token],
        ] {
            let fake = FakeOp::new();

            let value = fake.get_with_connect(None, connect).unwrap().unwrap();

            assert_eq!(value.expose_secret(), b"shim-secret");
            assert_eq!(fake.invocations(), [PROBE_CALL.to_string(), read_call()]);
        }
    }

    #[cfg(unix)]
    #[test]
    fn failed_read_with_service_account_token_reports_the_read_error_unchanged() {
        let stderr = RATE_LIMITED_STDERR;
        let fake = FakeOp::new();
        fake.fail("read", stderr);

        let error = fake.get(Some("ops_test_token")).unwrap_err();

        assert_eq!(
            error.to_string(),
            SecretSpecError::ProviderOperationFailed(stderr.to_string()).to_string()
        );
        assert_eq!(fake.invocations(), [read_call()]);

        // The read's own signed-out mapping still applies.
        let fake = FakeOp::new();
        fake.fail("read", "[ERROR] account is not signed in\n");

        let error = fake.get(Some("ops_test_token")).unwrap_err();

        assert_eq!(
            error.to_string(),
            SecretSpecError::ProviderOperationFailed(AUTH_REQUIRED_HELP.to_string()).to_string()
        );
        assert_eq!(fake.invocations(), [read_call()]);
    }

    #[cfg(unix)]
    #[test]
    fn failed_auth_probe_without_token_reports_auth_required_unchanged() {
        let fake = FakeOp::new();
        fake.fail("vault", "[ERROR] authentication required\n");

        let error = fake.get(None).unwrap_err();

        // The preflight guard hands the probe's own typed error to every
        // caller, so the report is the probe's, unchanged.
        let probe_error = SecretSpecError::ProviderOperationFailed(AUTH_REQUIRED_HELP.to_string());
        assert_eq!(
            error.to_string(),
            SecretSpecError::SharedProvider(std::sync::Arc::new(probe_error)).to_string()
        );
        assert_eq!(fake.invocations(), [PROBE_CALL]);
    }

    /// A rate-limited token fails every request until its limit resets, so the
    /// failed batch surfaces as is: no `op item list` recovery and no per-secret
    /// reads, each of which would spend another request.
    #[cfg(unix)]
    #[test]
    fn rate_limited_batch_read_fails_after_one_inject() {
        let fake = FakeOp::new();
        fake.fail("inject", RATE_LIMITED_STDERR);

        let error = fake
            .get_many(Some("ops_test_token"), &["password", "username"])
            .unwrap_err();

        match error {
            SecretSpecError::ProviderOperationFailed(message) => {
                assert_eq!(message, RATE_LIMITED_STDERR)
            }
            other => panic!("expected the inject error unchanged, got {other:?}"),
        }
        assert_eq!(fake.invocations(), [INJECT_CALL]);
    }

    /// The rate-limit stop is narrow: any other inject failure keeps the
    /// recovery path. Here the vault listing fails too, with a non-auth error,
    /// so recovery keeps every ref and reads each one.
    #[cfg(unix)]
    #[test]
    fn other_batch_inject_failures_still_fall_back_to_reads() {
        let fake = FakeOp::new();
        fake.fail(
            "inject",
            "[ERROR] 2026/09/26 17:16:43 could not resolve item UUID for item Ghost: \
             could not find item Ghost in vault Personal\n",
        );
        fake.fail(
            "item",
            "[ERROR] 2026/09/26 17:16:43 unexpected response from server\n",
        );

        let values = fake
            .get_many(Some("ops_test_token"), &["password", "username"])
            .unwrap();

        assert_eq!(values.len(), 2);
        for field in ["password", "username"] {
            assert_eq!(values[field].expose_secret(), b"shim-secret");
        }
        let calls = fake.invocations();
        assert_eq!(calls[..2], [INJECT_CALL.to_string(), item_list_call()]);
        let mut reads = calls[2..].to_vec();
        reads.sort();
        assert_eq!(
            reads,
            [field_read_call("password"), field_read_call("username")]
        );
    }

    // ---------------------------------------------------------------------
    // 1Password Connect: reads by title, writes through the service account.
    // These use the command seam with `connect_server` set directly, so they
    // never depend on the process environment's Connect variables.
    // ---------------------------------------------------------------------

    /// One `op` call seen through the command seam: its arguments and which
    /// of the two Connect variables it removes. Other removals, such as the
    /// stripping of any inherited `OP_SESSION_*`, are not recorded.
    struct ConnectCall {
        args: Vec<String>,
        removed: Vec<String>,
    }

    /// `op`'s refusal of `op item get <title>` for a title with `count` items
    /// through a Connect server (op 2.34).
    fn connect_title_stderr(title: &str, count: usize) -> String {
        format!(
            "[ERROR] 2026/10/05 11:09:49 could not retrieve item 'Personal/{title}': Found \
             {count} item(s) in vault \"hpiihduag55spagadi3ona3y6e\" with title \"{title}\"\n"
        )
    }

    /// [`connect_title_stderr`] as the error the executor returns.
    fn connect_title_error(title: &str, count: usize) -> SecretSpecError {
        SecretSpecError::ProviderOperationFailed(connect_title_stderr(title, count))
    }

    /// A Secure Note whose `value` field holds `value`, as `op item get`
    /// returns it.
    fn value_item(id: &str, value: &str) -> String {
        serde_json::json!({
            "id": id,
            "fields": [{ "id": "value", "type": "STRING", "label": "value", "value": value }]
        })
        .to_string()
    }

    /// A provider for `onepassword://Personal` whose `op` reaches a Connect
    /// server, with the service account token `token` when set, answering
    /// every call with `answer` and recording it.
    fn connect_provider(
        token: Option<&str>,
        answer: impl Fn(&[String]) -> Result<String> + Send + Sync + 'static,
    ) -> (
        OnePasswordProvider,
        std::sync::Arc<std::sync::Mutex<Vec<ConnectCall>>>,
    ) {
        use std::sync::{Arc, Mutex};

        let mut provider_config = config("onepassword://Personal");
        provider_config.service_account_token = token.map(str::to_string);
        let mut provider = OnePasswordProvider::new(provider_config);
        provider.connect_server = true;
        let calls = Arc::new(Mutex::new(Vec::new()));
        let observed = Arc::clone(&calls);
        provider.command_override = Some(Arc::new(move |command, _stdin| {
            let args = command_args(command);
            let removed = command
                .get_envs()
                .filter(|(key, value)| {
                    value.is_none()
                        && [OP_CONNECT_HOST_ENV, OP_CONNECT_TOKEN_ENV]
                            .contains(&key.to_str().unwrap_or(""))
                })
                .map(|(key, _)| key.to_string_lossy().into_owned())
                .collect();
            observed.lock().unwrap().push(ConnectCall {
                args: args.clone(),
                removed,
            });
            answer(&args)
        }));
        (provider, calls)
    }

    fn title_get_call(title: &str) -> Vec<String> {
        [
            "item", "get", title, "--vault", "Personal", "--format", "json",
        ]
        .map(str::to_string)
        .to_vec()
    }

    fn convention(key: &str) -> Address<'_> {
        Address::Convention {
            project: "app",
            profile: "default",
            key,
        }
    }

    #[test]
    fn connect_batch_reads_each_title_with_item_get() {
        let (provider, calls) = connect_provider(None, |args| match args[2].as_str() {
            "secretspec/app/default/PRESENT" => Ok(value_item("id-present", "present value")),
            title @ "secretspec/app/default/ABSENT" => Err(connect_title_error(title, 0)),
            other => panic!("unexpected item get {other}"),
        });
        // A whole-item address naming the same title is read once and fanned out.
        let same_item = crate::config::NativeAddress {
            item: "secretspec/app/default/PRESENT".to_string(),
            ..Default::default()
        };

        let values = provider
            .get_many(&[
                ("PRESENT", convention("PRESENT")),
                ("ABSENT", convention("ABSENT")),
                ("SAME", Address::Native(&same_item)),
            ])
            .unwrap();

        assert_eq!(values.len(), 2);
        assert_eq!(values["PRESENT"].expose_secret(), b"present value");
        assert_eq!(values["SAME"].expose_secret(), b"present value");
        let calls = calls.lock().unwrap();
        let args: Vec<_> = calls.iter().map(|call| call.args.clone()).collect();
        assert_eq!(
            args,
            [
                title_get_call("secretspec/app/default/PRESENT"),
                title_get_call("secretspec/app/default/ABSENT"),
            ]
        );
        assert!(calls.iter().all(|call| call.removed.is_empty()));
    }

    #[test]
    fn connect_batch_stops_at_any_other_error_and_returns_it_unchanged() {
        // A title shared by two items, and a rate limit, both stop the batch.
        for error in [
            connect_title_error("secretspec/app/default/FIRST", 2),
            SecretSpecError::ProviderOperationFailed(
                "[ERROR] 2026/10/05 11:10:00 Too many requests. Your client has been \
                 rate-limited. Try again in 55 seconds\n"
                    .to_string(),
            ),
        ] {
            let expected = error.to_string();
            let error = std::sync::Mutex::new(Some(error));
            let (provider, calls) = connect_provider(None, move |_| {
                Err(error.lock().unwrap().take().expect("one call only"))
            });

            let returned = provider
                .get_many(&[
                    ("FIRST", convention("FIRST")),
                    ("SECOND", convention("SECOND")),
                ])
                .unwrap_err();

            assert_eq!(returned.to_string(), expected);
            assert_eq!(calls.lock().unwrap().len(), 1);
        }
    }

    #[test]
    fn connect_single_read_of_a_missing_title_is_absent() {
        let (provider, calls) =
            connect_provider(None, |args| Err(connect_title_error(&args[2], 0)));

        assert!(provider.get(convention("MISSING")).unwrap().is_none());
        assert_eq!(calls.lock().unwrap().len(), 1);
    }

    #[test]
    fn connect_ref_existence_check_lists_nothing() {
        let (provider, calls) = connect_provider(None, |_| panic!("no op call expected"));
        let refs = vec![BatchRef {
            uri: "op://Personal/aaa111/password".to_string(),
            vault: "Personal".to_string(),
            item: "aaa111".to_string(),
        }];

        assert_eq!(provider.flag_refs_with_existing_items(&refs).unwrap(), None);
        assert!(calls.lock().unwrap().is_empty());
    }

    /// Answers a convention write: the listing finds `existing` (when set),
    /// `item get` returns it (or reports no such title), and `item edit`/
    /// `item create` succeed.
    fn write_answer(existing: Option<&'static str>) -> impl Fn(&[String]) -> Result<String> {
        move |args| {
            match (args[0].as_str(), args[1].as_str()) {
            ("item", "list") => Ok(match existing {
                Some(id) => format!(r#"[{{"id":"{id}","title":"secretspec/app/default/API_KEY"}}]"#),
                None => "[]".to_string(),
            }),
            ("item", "get") => match existing {
                Some(id) => Ok(serde_json::json!({
                    "id": id,
                    "title": "secretspec/app/default/API_KEY",
                    "category": "SECURE_NOTE",
                    "fields": [{ "id": "value", "type": "CONCEALED", "label": "value", "value": "old" }]
                })
                .to_string()),
                None => Err(connect_title_error(&args[2], 0)),
            },
            ("item", "edit") | ("item", "create") => Ok(String::new()),
            _ => panic!("unexpected op invocation: {args:?}"),
        }
        }
    }

    #[test]
    fn connect_writes_go_through_the_service_account_token() {
        for (existing, subcommands) in [
            (
                Some("itemid0000000000000000000a"),
                ["list", "get", "edit"].as_slice(),
            ),
            (None, ["list", "create"].as_slice()),
        ] {
            let (provider, calls) =
                connect_provider(Some("ops_test_token"), write_answer(existing));

            set_convention(&provider).unwrap();
            // A read afterwards still goes to Connect.
            provider.get(convention("API_KEY")).unwrap();

            let calls = calls.lock().unwrap();
            let (writes, read) = calls.split_at(calls.len() - 1);
            assert_eq!(
                writes
                    .iter()
                    .map(|call| call.args[1].as_str())
                    .collect::<Vec<_>>(),
                subcommands
            );
            for call in writes {
                let mut removed = call.removed.clone();
                removed.sort();
                assert_eq!(
                    removed,
                    [OP_CONNECT_HOST_ENV, OP_CONNECT_TOKEN_ENV],
                    "{:?}",
                    call.args
                );
            }
            assert_eq!(
                read[0].args,
                title_get_call("secretspec/app/default/API_KEY")
            );
            assert!(read[0].removed.is_empty());
        }
    }

    #[test]
    fn connect_writes_without_a_token_stay_on_connect() {
        use crate::tests::EnvVarGuard;

        // The token can also come from the environment, so hold the env lock
        // and remove it there too.
        let _lock = crate::tests::scrub_resolution_env();
        let _token = EnvVarGuard::remove(OP_SERVICE_ACCOUNT_TOKEN_ENV);
        let refusal = "[ERROR] 2026/10/05 11:09:48 \"op item list\" doesn't work with Connect. \
                       Please unset 'OP_CONNECT_HOST' and 'OP_CONNECT_TOKEN' to use this command.\n";
        let (provider, calls) = connect_provider(None, move |_| {
            Err(SecretSpecError::ProviderOperationFailed(
                refusal.to_string(),
            ))
        });

        let error = set_convention(&provider).unwrap_err();

        assert_eq!(
            error.to_string(),
            SecretSpecError::ProviderOperationFailed(refusal.to_string()).to_string()
        );
        let calls = calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert!(calls[0].removed.is_empty());
    }

    #[test]
    fn writes_without_a_connect_server_keep_the_environment() {
        let (mut provider, calls) = connect_provider(
            Some("ops_test_token"),
            write_answer(Some("itemid0000000000000000000a")),
        );
        provider.connect_server = false;

        set_convention(&provider).unwrap();

        let calls = calls.lock().unwrap();
        assert_eq!(calls.len(), 3);
        assert!(calls.iter().all(|call| call.removed.is_empty()));
    }

    #[test]
    fn connect_absence_needs_the_exact_not_found_diagnostic() {
        // Each of these must stay an error, not become absence: a title that
        // quotes the not-found phrase but is shared by two items, the phrase
        // with another title, extra lines, and a non-alphanumeric vault id.
        let quoting = "Found 0 item(s) in vault";
        for (title, stderr) in [
            (quoting, connect_title_stderr(quoting, 2)),
            (
                "secretspec/app/default/KEY",
                connect_title_stderr("secretspec/app/default/OTHER", 0),
            ),
            (
                "secretspec/app/default/KEY",
                format!(
                    "{}[ERROR] 2026/10/05 11:09:50 something else\n",
                    connect_title_stderr("secretspec/app/default/KEY", 0)
                ),
            ),
            (
                "secretspec/app/default/KEY",
                "[ERROR] 2026/10/05 11:09:49 could not retrieve item \
                 'Personal/secretspec/app/default/KEY': Found 0 item(s) in vault \"a b\" with \
                 title \"secretspec/app/default/KEY\"\n"
                    .to_string(),
            ),
        ] {
            let expected = stderr.clone();
            let (provider, calls) = connect_provider(None, move |_| {
                Err(SecretSpecError::ProviderOperationFailed(stderr.clone()))
            });
            let addr = crate::config::NativeAddress {
                item: title.to_string(),
                ..Default::default()
            };

            let error = provider.get(Address::Native(&addr)).unwrap_err();

            assert_eq!(
                error.to_string(),
                SecretSpecError::ProviderOperationFailed(expected).to_string()
            );
            assert_eq!(calls.lock().unwrap().len(), 1);
        }
    }

    #[test]
    fn connect_never_falls_back_to_listing_a_shared_title() {
        // A title spelling the account path's duplicate message must not send
        // a read under Connect into the listing fallback.
        let title = "More than one item";
        let stderr = connect_title_stderr(title, 2);
        let expected = stderr.clone();
        let (provider, calls) = connect_provider(None, move |args| {
            assert_eq!(args[1], "get", "no listing under Connect");
            Err(SecretSpecError::ProviderOperationFailed(stderr.clone()))
        });
        let addr = crate::config::NativeAddress {
            item: title.to_string(),
            ..Default::default()
        };

        let error = provider.get(Address::Native(&addr)).unwrap_err();

        assert_eq!(
            error.to_string(),
            SecretSpecError::ProviderOperationFailed(expected).to_string()
        );
        assert_eq!(calls.lock().unwrap().len(), 1);
    }

    #[test]
    fn without_connect_the_not_found_diagnostic_is_an_error() {
        // The account path keeps its own classification unchanged.
        let (mut provider, calls) =
            connect_provider(None, |args| Err(connect_title_error(&args[2], 0)));
        provider.connect_server = false;

        assert!(provider.get(convention("MISSING")).is_err());
        assert_eq!(calls.lock().unwrap().len(), 1);
    }

    /// [`connect_provider`] for a provider whose URI says `connect=never`,
    /// with `connect_server` false as [`OnePasswordProvider::new`] computes it
    /// then (checked from the URI in
    /// `connect_never_from_the_uri_ignores_a_configured_connect_server`).
    fn connect_never_provider(
        token: Option<&str>,
        answer: impl Fn(&[String]) -> Result<String> + Send + Sync + 'static,
    ) -> (
        OnePasswordProvider,
        std::sync::Arc<std::sync::Mutex<Vec<ConnectCall>>>,
    ) {
        let (mut provider, calls) = connect_provider(token, answer);
        provider.config.connect = ConnectUse::Never;
        provider.connect_server = false;
        (provider, calls)
    }

    #[test]
    fn connect_never_drops_the_connect_variables_from_every_call() {
        // Reads and writes alike, with and without a service account token.
        for token in [Some("ops_test_token"), None] {
            let (provider, calls) =
                connect_never_provider(token, write_answer(Some("itemid0000000000000000000a")));

            set_convention(&provider).unwrap();
            provider.get(convention("API_KEY")).unwrap();

            let calls = calls.lock().unwrap();
            // The write's list, get and edit, then the read's get by title.
            assert_eq!(
                calls
                    .iter()
                    .map(|call| call.args[1].as_str())
                    .collect::<Vec<_>>(),
                ["list", "get", "edit", "get"]
            );
            for call in calls.iter() {
                let mut removed = call.removed.clone();
                removed.sort();
                assert_eq!(
                    removed,
                    [OP_CONNECT_HOST_ENV, OP_CONNECT_TOKEN_ENV],
                    "{:?}",
                    call.args
                );
            }
        }
    }

    #[test]
    fn connect_never_keeps_the_account_paths_classification() {
        // Connect's not-found diagnostic is an error off Connect, as without
        // a Connect server.
        let (provider, calls) =
            connect_never_provider(None, |args| Err(connect_title_error(&args[2], 0)));

        assert!(provider.get(convention("MISSING")).is_err());
        assert_eq!(calls.lock().unwrap().len(), 1);
    }

    /// From the URI: with both Connect variables set, `connect=never` builds a
    /// provider that is not on Connect, and its auth preflight is not shared
    /// with one that is.
    #[cfg(unix)]
    #[test]
    fn connect_never_from_the_uri_ignores_a_configured_connect_server() {
        use crate::tests::EnvVarGuard;

        let [host, token] = CONNECT;
        let _lock = crate::tests::scrub_resolution_env();
        let _token = EnvVarGuard::remove(OP_SERVICE_ACCOUNT_TOKEN_ENV);
        let _host = EnvVarGuard::set(OP_CONNECT_HOST_ENV, host.unwrap());
        let _connect_token = EnvVarGuard::set(OP_CONNECT_TOKEN_ENV, token.unwrap());
        CONNECT_ENV_IN_TEST.with(|in_test| in_test.set(true));
        let never = OnePasswordProvider::new(config("onepassword://Personal?connect=never"));
        let env = OnePasswordProvider::new(config("onepassword://Personal"));
        CONNECT_ENV_IN_TEST.with(|in_test| in_test.set(false));

        assert!(!never.connect_server);
        assert!(env.connect_server);
        assert_ne!(never.auth_scope_key(), env.auth_scope_key());
    }

    // ---------------------------------------------------------------------
    // `connect=require`: reads only through Connect, never the account.
    // ---------------------------------------------------------------------

    /// Connect variables for the `connect=require` tests (never contacted).
    const REQUIRE_HOST: &str = "http://connect.require.test:8080";
    const REQUIRE_CONNECT_TOKEN: &str = "connect_require_test_token";
    /// Service account tokens a `connect=require` call must never pass on.
    const REQUIRE_CONFIG_TOKEN: &str = "ops_require_config_token";
    const REQUIRE_ENV_TOKEN: &str = "ops_require_env_token";

    /// One `op` call seen through the command seam: its arguments and every
    /// environment change it makes (`None` for a removal), sorted by key.
    struct RequireCall {
        args: Vec<String>,
        envs: Vec<(String, Option<String>)>,
    }

    /// A provider built from `onepassword://Personal?connect=require` with a
    /// service account token in its configuration, answering every call with
    /// `answer` and recording it.
    fn connect_require_provider(
        answer: impl Fn(&[String]) -> Result<String> + Send + Sync + 'static,
    ) -> (
        OnePasswordProvider,
        std::sync::Arc<std::sync::Mutex<Vec<RequireCall>>>,
    ) {
        use std::sync::{Arc, Mutex};

        let mut provider_config = config("onepassword://Personal?connect=require");
        provider_config.service_account_token = Some(REQUIRE_CONFIG_TOKEN.to_string());
        let mut provider = OnePasswordProvider::new(provider_config);
        let calls = Arc::new(Mutex::new(Vec::new()));
        let observed = Arc::clone(&calls);
        provider.command_override = Some(Arc::new(move |command, _stdin| {
            let args = command_args(command);
            let mut envs: Vec<_> = command
                .get_envs()
                .filter(|(key, _)| !key.to_string_lossy().starts_with("OP_SESSION_"))
                .map(|(key, value)| {
                    (
                        key.to_string_lossy().into_owned(),
                        value.map(|value| value.to_string_lossy().into_owned()),
                    )
                })
                .collect();
            envs.sort();
            observed.lock().unwrap().push(RequireCall {
                args: args.clone(),
                envs,
            });
            answer(&args)
        }));
        (provider, calls)
    }

    /// Runs `operation` holding the env lock, with `OP_SERVICE_ACCOUNT_TOKEN`
    /// set to [`REQUIRE_ENV_TOKEN`] and the two Connect variables set to
    /// `host` and `token` (each removed when `None`), visible to the provider
    /// for the whole operation.
    fn with_require_env<T>(
        host: Option<&str>,
        token: Option<&str>,
        operation: impl FnOnce() -> T,
    ) -> T {
        use crate::tests::EnvVarGuard;

        let set_or_remove = |key, value: Option<&str>| match value {
            Some(value) => EnvVarGuard::set(key, value),
            None => EnvVarGuard::remove(key),
        };
        let _lock = crate::tests::scrub_resolution_env();
        let _token = EnvVarGuard::set(OP_SERVICE_ACCOUNT_TOKEN_ENV, REQUIRE_ENV_TOKEN);
        let _host = set_or_remove(OP_CONNECT_HOST_ENV, host);
        let _connect_token = set_or_remove(OP_CONNECT_TOKEN_ENV, token);
        CONNECT_ENV_IN_TEST.with(|in_test| in_test.set(true));
        let result = operation();
        CONNECT_ENV_IN_TEST.with(|in_test| in_test.set(false));
        result
    }

    /// An error's text must not quote any token or the Connect host.
    fn assert_quotes_no_credential(error: &SecretSpecError) {
        let message = error.to_string();
        for value in [
            REQUIRE_HOST,
            REQUIRE_CONNECT_TOKEN,
            REQUIRE_CONFIG_TOKEN,
            REQUIRE_ENV_TOKEN,
            EDIT_SECRET,
        ] {
            assert!(!message.contains(value), "{message}");
        }
    }

    #[test]
    fn try_from_reads_connect_require() {
        let require = config("onepassword+token://Production?connect=require");
        assert_eq!(require.connect, ConnectUse::Require);
        assert_eq!(require.default_vault.as_deref(), Some("Production"));
        assert_eq!(
            config("onepassword://work@Production?connect=require").connect,
            ConnectUse::Require
        );
    }

    #[test]
    fn uri_round_trips_connect_require() {
        for source in [
            "onepassword://Production?connect=require",
            "onepassword://work@Production?connect=require",
            "onepassword://?connect=require",
        ] {
            let provider = OnePasswordProvider::new(config(source));
            assert_eq!(provider.uri(), source);
            assert_eq!(config(&provider.uri()).connect, ConnectUse::Require);
        }
        // `never` and the default are unchanged.
        assert_eq!(
            OnePasswordProvider::new(config("onepassword://Production?connect=never")).uri(),
            "onepassword://Production?connect=never"
        );
        assert_eq!(
            OnePasswordProvider::new(config("onepassword://Production")).uri(),
            "onepassword://Production"
        );
    }

    /// Every read reaches `op` with the two Connect variables it was checked
    /// against and without the service account token, whether that token
    /// comes from the configuration or the environment, and the auth probe
    /// never runs.
    #[test]
    fn connect_require_reads_get_the_connect_variables_and_no_account_token() {
        let (provider, calls) = connect_require_provider(|args| match args[0].as_str() {
            "item" => Ok(value_item("id-item", "item value")),
            "read" => Ok("field value".to_string()),
            other => panic!("unexpected op call {other}"),
        });

        let (item, field) =
            with_require_env(Some(REQUIRE_HOST), Some(REQUIRE_CONNECT_TOKEN), || {
                provider.check_auth().unwrap();
                let item = provider.get(convention("API_KEY")).unwrap().unwrap();
                let field = provider
                    .get(Address::Native(&crate::config::NativeAddress {
                        item: "aaa111".to_string(),
                        field: Some("password".to_string()),
                        vault: Some("Personal".to_string()),
                        ..Default::default()
                    }))
                    .unwrap()
                    .unwrap();
                (item, field)
            });

        assert_eq!(item.expose_secret(), b"item value");
        assert_eq!(field.expose_secret(), b"field value");
        let calls = calls.lock().unwrap();
        assert_eq!(
            calls
                .iter()
                .map(|call| call.args.clone())
                .collect::<Vec<_>>(),
            [
                title_get_call("secretspec/app/default/API_KEY"),
                ["read", "--no-newline", "op://Personal/aaa111/password"]
                    .map(str::to_string)
                    .to_vec(),
            ]
        );
        for call in calls.iter() {
            assert_eq!(
                call.envs,
                [
                    (
                        OP_CONNECT_HOST_ENV.to_string(),
                        Some(REQUIRE_HOST.to_string())
                    ),
                    (
                        OP_CONNECT_TOKEN_ENV.to_string(),
                        Some(REQUIRE_CONNECT_TOKEN.to_string())
                    ),
                    (OP_SERVICE_ACCOUNT_TOKEN_ENV.to_string(), None),
                ],
                "{:?}",
                call.args
            );
        }
    }

    /// A batch read lists nothing and still runs only Connect reads.
    #[test]
    fn connect_require_batch_reads_list_nothing() {
        let (provider, calls) = connect_require_provider(|args| {
            assert_eq!(args[..2], ["item", "get"], "only Connect reads");
            Ok(value_item("id-item", "item value"))
        });

        let values = with_require_env(Some(REQUIRE_HOST), Some(REQUIRE_CONNECT_TOKEN), || {
            provider
                .get_many(&[
                    ("FIRST", convention("FIRST")),
                    ("SECOND", convention("SECOND")),
                ])
                .unwrap()
        });

        assert_eq!(values.len(), 2);
        let calls = calls.lock().unwrap();
        assert_eq!(calls.len(), 2);
        assert!(calls.iter().all(|call| {
            call.envs
                .contains(&(OP_SERVICE_ACCOUNT_TOKEN_ENV.to_string(), None))
        }));
    }

    #[test]
    fn connect_require_without_both_connect_variables_errs_and_runs_no_op() {
        for (host, token) in [
            (None, None),
            (Some(REQUIRE_HOST), None),
            (None, Some(REQUIRE_CONNECT_TOKEN)),
            (Some(REQUIRE_HOST), Some("")),
            (Some(""), Some(REQUIRE_CONNECT_TOKEN)),
        ] {
            let (provider, calls) = connect_require_provider(|_| panic!("op must not run"));

            let (single, batch, auth) = with_require_env(host, token, || {
                (
                    provider.get(convention("API_KEY")).unwrap_err(),
                    provider
                        .get_many(&[("FIRST", convention("FIRST"))])
                        .unwrap_err(),
                    provider.check_auth(),
                )
            });

            for error in [&single, &batch] {
                assert_eq!(
                    error.to_string(),
                    SecretSpecError::ProviderOperationFailed(CONNECT_REQUIRED_UNSET.to_string())
                        .to_string(),
                    "{host:?} {token:?}"
                );
                assert_quotes_no_credential(error);
            }
            // The auth probe is skipped, so the error comes from the read.
            assert!(auth.is_ok());
            assert!(calls.lock().unwrap().is_empty(), "{host:?} {token:?}");
        }
    }

    #[test]
    fn connect_require_refuses_writes_without_running_op() {
        let (provider, calls) = connect_require_provider(|_| panic!("op must not run"));
        let field = crate::config::NativeAddress {
            item: "aaa111".to_string(),
            field: Some("password".to_string()),
            vault: Some("Personal".to_string()),
            ..Default::default()
        };
        let whole_item = crate::config::NativeAddress {
            item: "secretspec/app/default/API_KEY".to_string(),
            ..Default::default()
        };

        let errors = with_require_env(Some(REQUIRE_HOST), Some(REQUIRE_CONNECT_TOKEN), || {
            let value = SecretBytes::from_utf8(EDIT_SECRET.to_string());
            vec![
                set_convention(&provider).unwrap_err(),
                provider.set(Address::Native(&field), &value).unwrap_err(),
                provider
                    .set(Address::Native(&whole_item), &value)
                    .unwrap_err(),
                provider
                    .set_expiring(
                        convention("API_KEY"),
                        &value,
                        std::time::Duration::from_secs(60),
                    )
                    .unwrap_err(),
                provider.check_writable(convention("API_KEY")).unwrap_err(),
            ]
        });

        for error in &errors {
            assert_eq!(
                error.to_string(),
                SecretSpecError::ProviderOperationFailed(CONNECT_REQUIRED_READ_ONLY.to_string())
                    .to_string()
            );
            assert_quotes_no_credential(error);
        }
        assert!(calls.lock().unwrap().is_empty());
    }

    /// Account-only commands and the write route are refused at the
    /// executor itself, whatever path reaches it.
    #[test]
    fn connect_require_refuses_account_only_commands_without_running_op() {
        let (provider, calls) = connect_require_provider(|_| panic!("op must not run"));

        with_require_env(Some(REQUIRE_HOST), Some(REQUIRE_CONNECT_TOKEN), || {
            for (route, args, expected) in [
                (
                    OpRoute::Ambient,
                    ["vault", "list", "--format", "json"].as_slice(),
                    "`op vault list`",
                ),
                (
                    OpRoute::Ambient,
                    &["item", "list", "--vault", "Personal", "--format", "json"],
                    "`op item list`",
                ),
                (
                    OpRoute::Ambient,
                    &["item", "edit", "id", "--vault", "Personal"],
                    "`op item edit`",
                ),
                (
                    OpRoute::Ambient,
                    &["item", "create", "--vault", "Personal", "-"],
                    "`op item create`",
                ),
                (
                    OpRoute::Write,
                    &[
                        "item", "get", "id", "--vault", "Personal", "--format", "json",
                    ],
                    CONNECT_REQUIRED_READ_ONLY,
                ),
            ] {
                let error = provider
                    .execute_op_command_via(route, args, None)
                    .unwrap_err();
                assert!(error.to_string().contains(expected), "{error}");
                assert_quotes_no_credential(&error);
            }
            assert!(provider.is_authenticated().is_err());
            assert!(
                provider
                    .find_item_id("title", "Personal", OpRoute::Ambient)
                    .is_err()
            );
        });

        assert!(calls.lock().unwrap().is_empty());
    }

    /// From the URI, `connect=require` is on Connect even before its
    /// variables are checked, so the auth probe is skipped, and its preflight
    /// is not shared with a `connect=never` provider.
    #[test]
    fn connect_require_from_the_uri_is_on_connect() {
        let require = OnePasswordProvider::new(config("onepassword://Personal?connect=require"));
        let never = OnePasswordProvider::new(config("onepassword://Personal?connect=never"));

        assert!(require.connect_server);
        assert_ne!(require.auth_scope_key(), never.auth_scope_key());
    }

    #[test]
    fn connect_require_reads_unsafe_native_name_without_listing() {
        let (provider, calls) = connect_require_provider(|args| match args[2].as_str() {
            "db/primary" => Ok(UNSAFE_ITEM_JSON.to_string()),
            "db/duplicate" => Err(SecretSpecError::ProviderOperationFailed(
                "Found 2 item(s)".to_string(),
            )),
            _ => unreachable!("unexpected item lookup"),
        });
        with_require_env(Some(REQUIRE_HOST), Some(REQUIRE_CONNECT_TOKEN), || {
            let address = |item: &str| crate::config::NativeAddress {
                item: item.to_string(),
                field: Some("token".to_string()),
                ..Default::default()
            };
            let value = provider
                .get(Address::Native(&address("db/primary")))
                .unwrap()
                .unwrap();
            assert_eq!(value.expose_secret(), b"top-level");
            let result = provider.get(Address::Native(&address("db/duplicate")));
            assert!(matches!(
                result,
                Err(SecretSpecError::ProviderOperationFailed(message))
                    if message == "Found 2 item(s)"
            ));
        });
        let calls = calls.lock().unwrap();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].args, title_get_call("db/primary"));
        assert_eq!(calls[1].args, title_get_call("db/duplicate"));
    }

    #[test]
    fn op_uri_safety_follows_the_allowed_character_set() {
        assert!(is_op_uri_safe("Prod Vault"));
        assert!(is_op_uri_safe("my-item_1.v2"));
        assert!(!is_op_uri_safe(""));
        assert!(!is_op_uri_safe("team:prod"));
        assert!(!is_op_uri_safe("a/b"));
        assert!(!is_op_uri_safe("quote\""));
    }

    const UNSAFE_ITEM_JSON: &str = r#"{
        "id": "abc123",
        "fields": [
            {"id": "notesPlain", "type": "STRING", "label": "token", "value": "in-section",
             "section": {"id": "sec1", "label": "Extra"}},
            {"id": "tok", "type": "CONCEALED", "label": "token", "value": "top-level"},
            {"id": "other", "type": "STRING", "label": "other", "value": "x"}
        ]
    }"#;

    #[test]
    fn unsafe_names_read_through_item_get_instead_of_op_read() {
        use std::sync::{Arc, Mutex};

        let calls = Arc::new(Mutex::new(Vec::<Vec<String>>::new()));
        let observed = Arc::clone(&calls);
        let mut provider = OnePasswordProvider::new(config("onepassword://Personal"));
        provider.command_override = Some(Arc::new(move |command, _stdin| {
            let args = command_args(command);
            observed.lock().unwrap().push(args);
            Ok(UNSAFE_ITEM_JSON.to_string())
        }));

        let native = crate::config::NativeAddress {
            vault: Some("team:prod".to_string()),
            item: "db/primary".to_string(),
            field: Some("token".to_string()),
            ..Default::default()
        };
        let value = provider.get(Address::Native(&native)).unwrap().unwrap();
        assert_eq!(value.expose_secret(), b"top-level");

        let calls = calls.lock().unwrap();
        assert_eq!(
            *calls,
            [[
                "item",
                "get",
                "db/primary",
                "--vault",
                "team:prod",
                "--format",
                "json"
            ]]
        );
    }

    #[test]
    fn unsafe_names_select_the_requested_section() {
        use std::sync::Arc;

        let mut provider = OnePasswordProvider::new(config("onepassword://Personal"));
        provider.command_override = Some(Arc::new(|_, _| Ok(UNSAFE_ITEM_JSON.to_string())));

        let native = crate::config::NativeAddress {
            item: "db/primary".to_string(),
            section: Some("extra".to_string()),
            field: Some("token".to_string()),
            ..Default::default()
        };
        let value = provider.get(Address::Native(&native)).unwrap().unwrap();
        assert_eq!(value.expose_secret(), b"in-section");
    }

    #[test]
    fn unsafe_names_with_missing_item_or_field_resolve_to_none() {
        use std::sync::Arc;

        let mut provider = OnePasswordProvider::new(config("onepassword://Personal"));
        provider.command_override = Some(Arc::new(|command, _| {
            if command_args(command).contains(&"gone/item".to_string()) {
                Err(SecretSpecError::ProviderOperationFailed(
                    "\"gone/item\" isn't an item".to_string(),
                ))
            } else {
                Ok(UNSAFE_ITEM_JSON.to_string())
            }
        }));

        let missing_item = crate::config::NativeAddress {
            item: "gone/item".to_string(),
            field: Some("token".to_string()),
            ..Default::default()
        };
        assert!(
            provider
                .get(Address::Native(&missing_item))
                .unwrap()
                .is_none()
        );

        let missing_field = crate::config::NativeAddress {
            item: "db/primary".to_string(),
            field: Some("nope".to_string()),
            ..Default::default()
        };
        assert!(
            provider
                .get(Address::Native(&missing_field))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn get_many_splits_safe_refs_to_inject_and_unsafe_refs_to_item_get() {
        use std::sync::{Arc, Mutex};

        let calls = Arc::new(Mutex::new(Vec::<Vec<String>>::new()));
        let observed = Arc::clone(&calls);
        let mut provider = OnePasswordProvider::new(config("onepassword://Personal"));
        provider.command_override = Some(Arc::new(move |command, stdin| {
            let args = command_args(command);
            observed.lock().unwrap().push(args.clone());
            match args.first().map(String::as_str) {
                Some("inject") => Ok(stdin
                    .unwrap()
                    .replace("{{ op://Personal/One/password }}", "safe-one")
                    .replace("{{ op://Personal/Two/password }}", "safe-two")),
                Some("item") => Ok(UNSAFE_ITEM_JSON.to_string()),
                _ => unreachable!("unexpected mocked command"),
            }
        }));

        let one = crate::config::NativeAddress {
            item: "One".to_string(),
            field: Some("password".to_string()),
            ..Default::default()
        };
        let two = crate::config::NativeAddress {
            item: "Two".to_string(),
            field: Some("password".to_string()),
            ..Default::default()
        };
        let odd = crate::config::NativeAddress {
            vault: Some("team:prod".to_string()),
            item: "db/primary".to_string(),
            field: Some("token".to_string()),
            ..Default::default()
        };
        let results = provider
            .get_many(&[
                ("ONE", Address::Native(&one)),
                ("TWO", Address::Native(&two)),
                ("ODD", Address::Native(&odd)),
                ("ODD_COPY", Address::Native(&odd)),
            ])
            .unwrap();

        assert!(secret_matches(&results, "ONE", "safe-one"));
        assert!(secret_matches(&results, "TWO", "safe-two"));
        assert!(secret_matches(&results, "ODD", "top-level"));
        assert!(secret_matches(&results, "ODD_COPY", "top-level"));

        let calls = calls.lock().unwrap();
        assert_eq!(calls.len(), 2, "one inject plus one item get for the dup");
        assert_eq!(calls.iter().filter(|a| a[0] == "inject").count(), 1);
        assert_eq!(calls.iter().filter(|a| a[0] == "item").count(), 1);
    }
}
