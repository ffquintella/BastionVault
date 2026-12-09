use clap::{Args, Parser};
use derive_more::Deref;
use serde_json::Value;

use crate::{
    api::secret::Secret,
    command::{self, auth::LoginHandlers, CommandExecutor},
    errors::RvError,
    util,
    utils::kv_builder::KvPairParse,
};

#[derive(Parser, Deref)]
#[command(
    author,
    version,
    about = r#"Authenticates users or machines to BastionVault using the provided arguments. A
successful authentication results in a BastionVault token - conceptually similar to
a session token on a website. By default, this token is cached on the local
machine for future requests.

The default auth method is "token". If not supplied via the CLI,
BastionVault will prompt for input. If the argument is "-", the values are read
from stdin.

The -method flag allows using other auth methods, such as userpass, github, or
cert. For these, additional "K=V" pairs may be required. For example, to
authenticate to the userpass auth method:

    $ bvault login -method=userpass username=my-username

For more information about the list of configuration parameters available for
a given auth method, use the "bvault auth help TYPE" command. You can also use
"bvault auth list" to see the list of enabled auth methods.

If an auth method is enabled at a non-standard path, the -method flag still
refers to the canonical type, but the -path flag refers to the enabled path.
If a github auth method was enabled at "github-prod", authenticate like this:

    $ bvault login -method=github -path=github-prod

If the authentication is requested with response wrapping (via -wrap-ttl),
the returned token is automatically unwrapped unless:

- The -token-only flag is used, in which case this command will output
    the wrapping token.

- The -no-store flag is used, in which case this command will output the
    details of the wrapping token."#
)]
pub struct Login {
    #[clap(index = 1, value_name = "AUTH K=V...", help = r#"AUTH is specified as "key=value" pairs."#)]
    data: Vec<String>,

    #[deref]
    #[command(flatten, next_help_heading = "HTTP Options")]
    http_options: command::HttpOptions,

    #[command(flatten, next_help_heading = "Output Options")]
    output: command::OutputOptions,

    #[command(flatten, next_help_heading = "Command Options")]
    options: LoginOptions,
}

#[derive(Args)]
#[group(required = false, multiple = true)]
pub struct LoginOptions {
    #[arg(
        long,
        next_line_help = false,
        default_value = "token",
        value_name = "string",
        long_help = r#"Type of authentication to use such as "userpass" or "cert". Note this
corresponds to the TYPE, not the enabled path. Use -path to specify the
path where the authentication is enabled. The default is token."#
    )]
    method: String,

    #[arg(
        long,
        next_line_help = false,
        default_value = "",
        value_name = "string",
        long_help = r#"Remote path in BastionVault where the auth method is enabled. This defaults to
the TYPE of method (e.g. userpass -> userpass/)."#
    )]
    path: String,

    #[arg(
        long,
        next_line_help = true,
        default_value_t = false,
        long_help = r#"Do not display the token. The token will be still be stored to the
configured token helper. The default is false"#
    )]
    no_print: bool,

    #[arg(
        long,
        next_line_help = true,
        default_value_t = false,
        long_help = r#"Do not persist the issued token to the on-disk token helper
($BVAULT_TOKEN_FILE if set, otherwise ~/.vault-token). The token is still
printed unless --no-print is also passed. Useful for one-off invocations
where the caller already has a token-management strategy."#
    )]
    no_store: bool,
}

impl CommandExecutor for Login {
    #[inline]
    fn main(&self) -> Result<(), RvError> {
        let client = self.client()?;

        let mut auth_method = util::sanitize_path(&self.options.method);

        if auth_method.is_empty() {
            auth_method = "token".into();
        }

        let mut auth_path = self.options.path.clone();
        if auth_path.is_empty() {
            auth_path = util::ensure_trailing_slash(&auth_method);
        }

        let login_handler = LoginHandlers.get(&auth_method);
        if login_handler.is_none() {
            println!("Unknown auth method: {auth_method}.");
            println!(r#"Use "bvault auth list" to see the complete list of auth methods."#);
            println!("Additionally, some auth methods are only available via the HTTP API.");
            std::process::exit(1);
        }

        let mut auth_data = if auth_method == "token" && !self.data.is_empty() && !self.data[0].contains('=') {
            let mut data = self.data.clone();
            data[0] = format!("token={}", self.data[0]);
            data.to_map()
        } else {
            self.data.to_map()
        };

        if !auth_path.is_empty() {
            auth_data.insert("mount".into(), Value::String(auth_path));
        }

        let ret = login_handler.as_ref().unwrap().auth(&client, &auth_data)?;
        if ret.response_status != 200 {
            println!("Error authenticating: ");
            ret.print_debug_info();
            std::process::exit(2);
        }

        let response_value = ret.response_data.ok_or(RvError::ErrResponseDataInvalid)?;
        if let Some(hint) = mfa_hold_hint(&response_value) {
            println!("{hint}");
            std::process::exit(2);
        }

        let secret: Secret = serde_json::from_value(response_value)?;
        let auth = match &secret.auth {
            Some(a) => a,
            None => {
                println!("BastionVault returned a secret, but the secret has no authentication information attached. ");
                println!("This should never happen and is likely a bug.");
                std::process::exit(2);
            }
        };

        // Persist the issued token to the on-disk token helper so subsequent
        // commands in this shell can find it without VAULT_TOKEN gymnastics.
        // Failures are non-fatal — the token already printed below is still
        // usable by passing it explicitly.
        if !self.options.no_store && !auth.client_token.is_empty() {
            match util::write_persisted_token(&auth.client_token) {
                Ok(path) => log::debug!("persisted client token to {}", path.display()),
                Err(e) => eprintln!(
                    "warning: could not persist token to helper file: {e}. \
                     Re-run with --no-store to suppress this warning."
                ),
            }
        }

        if self.options.no_print {
            return Ok(());
        }

        self.output.print_secret(&secret, None)
    }
}

/// T590: a login held for its second factor carries no token, only
/// `{mfa_required, mfa_token, factors, needs_enrollment}`. Explain that, and
/// how to finish it, instead of reporting a missing-auth "bug". The
/// `mfa_token` is not printed here: it is in the response the caller holds.
fn mfa_hold_hint(response: &Value) -> Option<String> {
    let data = response.get("data").filter(|d| d.is_object()).unwrap_or(response);
    if response.get("auth").is_some_and(|a| !a.is_null()) || data.get("mfa_required") != Some(&Value::Bool(true)) {
        return None;
    }
    let factors: Vec<&str> = data
        .get("factors")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let next = if data.get("needs_enrollment") == Some(&Value::Bool(true)) {
        "this account must first enroll a security key, which needs the GUI or a WebAuthn client \
         (auth/<path>/v2/mfa/fido2/register/{begin,complete})"
            .to_string()
    } else if factors.contains(&"totp") {
        "finish with: bvault write auth/<path>/v2/mfa/totp mfa_token=<mfa_token> code=<code>".to_string()
    } else {
        "finish with a security key through auth/<path>/v2/mfa/fido2/{begin,complete}".to_string()
    };
    Some(format!(
        "Error authenticating: this login requires a second factor ({}) and no token was issued; {next}.",
        if factors.is_empty() { "none enrolled".to_string() } else { factors.join(", ") }
    ))
}

#[cfg(test)]
mod mfa_hint_tests {
    use serde_json::json;

    use super::mfa_hold_hint;

    #[test]
    fn a_held_login_explains_the_second_factor_and_a_token_reply_does_not() {
        let held =
            json!({ "data": { "mfa_required": true, "mfa_token": "bvmfa_x", "factors": ["totp"] }, "auth": null });
        let hint = mfa_hold_hint(&held).unwrap();
        assert!(hint.contains("second factor (totp)") && hint.contains("v2/mfa/totp"), "{hint}");
        assert!(!hint.contains("bvmfa_x"), "the mfa_token is never echoed: {hint}");
        let enroll = json!({ "data": { "mfa_required": true, "factors": [], "needs_enrollment": true } });
        assert!(mfa_hold_hint(&enroll).unwrap().contains("enroll a security key"));
        assert!(mfa_hold_hint(&json!({ "auth": { "client_token": "t" }, "data": null })).is_none());
        assert!(mfa_hold_hint(&json!({ "data": { "mfa_required": false } })).is_none());
    }
}

#[cfg(test)]
mod test {
    //use std::str::FromStr;

    use crate::test_utils::TestHttpServer;

    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn test_cli_login() {
        let mut test_http_server = TestHttpServer::new("test_cli_login", true).await;

        // set token
        test_http_server.token = test_http_server.root_token.clone();

        // mount usepass auth to path: pass
        let mount = "pass";
        let ret = test_http_server.mount_auth(mount, "userpass");
        println!("mount auth ret: {:?}", ret);
        assert!(ret.is_ok());

        // add user
        let username = "jinjiu";
        let password = "123123";
        let ret = test_http_server.cli(
            &["write"],
            &[&format!("auth/{}/users/{}", mount, username), &format!("password={}", password), "ttl=600"],
        );
        println!("add user ret: {:?}", ret);
        assert!(ret.is_ok());

        // clear token
        test_http_server.token.clear();

        // test login
        let ret = test_http_server.cli(
            &["login"],
            &[
                "--method=userpass",
                &format!("--path={}", mount),
                &format!("username={}", username),
                &format!("password={}", password),
            ],
        );
        println!("login ret: {:?}", ret);
        assert!(ret.is_ok());
    }
}
