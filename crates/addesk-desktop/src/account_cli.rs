//! `addesk-desktop account ...`: the ADdesk account from the command line
//! (phase 3, task 6), until there is a sign-in screen.
//!
//! The password is typed without echo. For scripts and tests,
//! `ADDESK_ACCOUNT_PASSWORD` supplies it instead (and `ADDESK_ACCOUNT_NEW_PASSWORD`
//! the new one for `recover`); two-factor and recovery codes are read from
//! standard input. The server is `ADDESK_SERVER` (see `connect.rs`).

use std::io::{BufRead, Write};

use addesk_core::account::{AccountClient, AccountClientError};
use addesk_core::proto::account::{AccountErrorCode, SecondFactor};
use addesk_core::proto::signal::DeviceId;

use crate::connect;

const USAGE: &str = "usage: addesk-desktop account <command>
  signup [email]          create an ADdesk account and sign this PC in
  login [email]           sign this PC in to an account
  status                  which account this PC is in
  devices                 the account's devices, and which are online
  logout [ID]             sign this PC (or another of the account's devices) out
  2fa on | 2fa off        two-factor codes from an authenticator app
  recover [email]         forgot the password: set a new one with a recovery code
  activity                recent sign-ins and changes";

/// This PC's name, as the default name of the device in the account.
pub fn device_name() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .ok()
        .map(|n| n.trim().chars().take(64).collect::<String>())
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| "ADdesk device".to_string())
}

fn line(prompt: &str) -> Result<String, String> {
    print!("{prompt}");
    std::io::stdout().flush().ok();
    let mut s = String::new();
    std::io::stdin().lock().read_line(&mut s).map_err(|e| e.to_string())?;
    Ok(s.trim().to_string())
}

fn secret(prompt: &str, env: &str) -> Result<String, String> {
    if let Ok(p) = std::env::var(env) {
        if !p.is_empty() {
            return Ok(p);
        }
    }
    rpassword::prompt_password(prompt).map_err(|e| e.to_string())
}

/// A new password, typed twice.
fn new_password(env: &str) -> Result<String, String> {
    if let Ok(p) = std::env::var(env) {
        if !p.is_empty() {
            return check_strength(p);
        }
    }
    let a = rpassword::prompt_password("New password: ").map_err(|e| e.to_string())?;
    let b = rpassword::prompt_password("Same password again: ").map_err(|e| e.to_string())?;
    if a != b {
        return Err("the two passwords are different".into());
    }
    check_strength(a)
}

fn check_strength(p: String) -> Result<String, String> {
    if p.chars().count() < 10 {
        return Err("use at least 10 characters (a few words together is easy to remember)".into());
    }
    Ok(p)
}

fn email_arg(args: &[String]) -> Result<String, String> {
    match args.first() {
        Some(e) => Ok(e.clone()),
        None => line("Email: "),
    }
}

fn explain(e: AccountClientError) -> String {
    match e.code() {
        Some(AccountErrorCode::InvalidCredentials) => "email or password is wrong".into(),
        Some(AccountErrorCode::Locked) => match &e {
            AccountClientError::Refused(r) => format!(
                "too many attempts; try again in {} s",
                r.retry_after_ms.unwrap_or(0).div_ceil(1000).max(1)
            ),
            _ => e.to_string(),
        },
        Some(AccountErrorCode::Unauthorized) => "this PC is not signed in to an ADdesk account (`account login`)".into(),
        _ => e.to_string(),
    }
}

fn when(ms: u64) -> String {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_millis() as u64;
    let ago = now.saturating_sub(ms) / 1000;
    match ago {
        0..=59 => "just now".into(),
        60..=3599 => format!("{} min ago", ago / 60),
        3600..=86_399 => format!("{} h ago", ago / 3600),
        _ => format!("{} days ago", ago / 86_400),
    }
}

/// Runs `account <args...>`.
pub fn run(args: Vec<String>) -> Result<(), Box<dyn std::error::Error>> {
    let rt = tokio::runtime::Runtime::new()?;
    if let Err(e) = rt.block_on(run_async(args)) {
        // Plain words, not the debug form of an error value.
        eprintln!("{e}");
        std::process::exit(1);
    }
    Ok(())
}

fn activity_words(kind: addesk_core::proto::account::ActivityKind) -> &'static str {
    use addesk_core::proto::account::ActivityKind::*;
    match kind {
        SignedUp => "account created",
        SignedIn => "signed in",
        SignInFailed => "sign-in failed",
        Locked => "locked for a while",
        SignedOut => "signed out",
        DeviceRemoved => "device signed out",
        TwoFactorOn => "two-factor on",
        TwoFactorOff => "two-factor off",
        Recovered => "password reset",
        RecoveryCodeUsed => "recovery code used",
        Unknown => "other",
    }
}

async fn run_async(args: Vec<String>) -> Result<(), String> {
    let Some(cmd) = args.first().cloned() else {
        return Err(USAGE.into());
    };
    let rest = &args[1..];
    let identity = connect::identity()?;
    let server = connect::server_url()?;
    let client = AccountClient::new(&server, identity).await.map_err(|e| connect_err(e, &server))?;
    let name = device_name();

    match cmd.as_str() {
        "signup" => {
            let email = email_arg(rest)?;
            let password = new_password("ADDESK_ACCOUNT_PASSWORD")?;
            println!("Creating the account (stretching the password on this PC takes a moment) ...");
            let r = client.signup(&email, &password, &name).await.map_err(explain)?;
            println!("Account created; this PC ({name}) is signed in.");
            println!();
            println!("RECOVERY CODES - save these somewhere safe (a password manager, or printed).");
            println!("Each one works once, to set a new password if you forget it or to stand in");
            println!("for a two-factor code. They are shown only now.");
            println!();
            for c in &r.recovery_codes {
                println!("    {c}");
            }
            println!();
        }
        "login" => {
            let email = email_arg(rest)?;
            let password = secret("Password: ", "ADDESK_ACCOUNT_PASSWORD")?;
            let r = match client.login(&email, &password, &name, None).await {
                Err(e) if e.code() == Some(AccountErrorCode::SecondFactorRequired) => {
                    let code = line("Two-factor code (or a recovery code): ")?;
                    let factor = if code.chars().all(|c| c.is_ascii_digit()) {
                        SecondFactor::Totp { code }
                    } else {
                        SecondFactor::RecoveryCode { code }
                    };
                    client.login(&email, &password, &name, Some(factor)).await
                }
                other => other,
            }
            .map_err(explain)?;
            println!("Signed in; this PC ({name}) is now in the account. {} recovery codes left.", r.recovery_codes_left);
            if r.recovery_codes_left <= 3 {
                println!("Few recovery codes are left; keep the remaining ones safe.");
            }
        }
        "status" => {
            let s = client.status().await.map_err(explain)?;
            println!("Account:          {}", s.email);
            println!("This PC:          {} (ID {})", name, client.device_id().grouped());
            println!("Devices:          {}", s.devices);
            println!("Two-factor:       {}", if s.two_factor { "on" } else { "off" });
            println!("Recovery codes:   {} left", s.recovery_codes_left);
        }
        "devices" => {
            let d = client.devices().await.map_err(explain)?;
            println!("{:<24} {:<13} {:<8} {}", "NAME", "ID", "ONLINE", "LAST SEEN");
            for x in d.devices {
                println!(
                    "{:<24} {:<13} {:<8} {}{}",
                    x.name,
                    x.device_id.grouped(),
                    if x.online { "yes" } else { "no" },
                    x.last_seen_at.map(when).unwrap_or_else(|| "-".into()),
                    if x.this_device { "   (this PC)" } else { "" }
                );
            }
        }
        "logout" => {
            let target = match rest.first() {
                Some(id) => Some(DeviceId::parse_typed(&rest.join(" ")).map_err(|_| format!("`{id}` is not a device ID"))?),
                None => None,
            };
            let other = target.as_ref().is_some_and(|t| t != client.device_id());
            client.logout(target).await.map_err(explain)?;
            println!("{}", if other { "That device is signed out of the account." } else { "This PC is signed out of the account." });
            println!("It can still be reached by its ID and connection password, as before.");
        }
        "2fa" => match rest.first().map(String::as_str) {
            Some("on") => {
                let s = client.totp_setup().await.map_err(explain)?;
                println!("Add this to your authenticator app (Google Authenticator, Microsoft Authenticator, 1Password ...):");
                println!();
                println!("    secret:  {}", s.secret);
                println!("    or link: {}", s.otpauth_uri);
                println!();
                let code = line("Then type the 6-digit code it shows: ")?;
                client.totp_confirm(&code).await.map_err(explain)?;
                println!("Two-factor is on: signing in now needs a code from the app (or a recovery code).");
            }
            Some("off") => {
                let code = line("Current two-factor code: ")?;
                client.totp_disable(&code).await.map_err(explain)?;
                println!("Two-factor is off.");
            }
            _ => return Err("usage: addesk-desktop account 2fa on|off".into()),
        },
        "recover" => {
            let email = email_arg(rest)?;
            let code = line("Recovery code: ")?;
            let password = new_password("ADDESK_ACCOUNT_NEW_PASSWORD")?;
            let r = client.recover(&email, &code, &password, &name).await.map_err(explain)?;
            println!("New password set. This PC is signed in; every other device was signed out.");
            println!("{} recovery codes left.", r.recovery_codes_left);
        }
        "activity" => {
            let a = client.activity().await.map_err(explain)?;
            for e in a.entries {
                let what = activity_words(e.kind);
                println!(
                    "{:<12} {:<18} {}{}",
                    when(e.at),
                    what,
                    e.device_id.map(|d| format!("from {}", d.grouped())).unwrap_or_default(),
                    e.detail.map(|d| format!("  ({d})")).unwrap_or_default()
                );
            }
        }
        _ => return Err(USAGE.into()),
    }
    Ok(())
}

fn connect_err(e: AccountClientError, server: &str) -> String {
    format!("cannot reach the ADdesk server at {server} ({e}); set ADDESK_SERVER to use another")
}

/// One line for `host` and `view`: which account this device is in.
pub async fn account_line(identity: std::sync::Arc<addesk_core::identity::DeviceIdentity>, device: DeviceId) -> String {
    let Ok(server) = connect::server_url() else {
        return "account: unknown".into();
    };
    let Ok(client) = AccountClient::with_device(&server, identity, device) else {
        return "account: unknown".into();
    };
    match client.status().await {
        Ok(s) => format!("account: {}", s.email),
        Err(e) if e.code() == Some(AccountErrorCode::Unauthorized) => "account: not signed in (optional: `addesk-desktop account login`)".into(),
        Err(_) => "account: unknown (server not reachable)".into(),
    }
}
