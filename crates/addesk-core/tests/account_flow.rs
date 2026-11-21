//! The account client against the Worker (phase 3, task 3): a whole account's
//! life with real Argon2id, real device signatures and real HTTP.
//!
//! Needs the Worker running with the accounts migration: in `server/`,
//! `npx.cmd wrangler d1 migrations apply addesk --local`, then `npm run dev`.
//! Then:
//!
//! ```text
//! cargo test -p addesk-core --test account_flow -- --ignored
//! ```
//!
//! `ADDESK_TEST_SERVER` points it elsewhere (default `http://127.0.0.1:8787`).

use std::sync::Arc;

use addesk_core::account::{totp_now, AccountClient};
use addesk_core::identity::DeviceIdentity;
use addesk_core::proto::account::{AccountErrorCode, ActivityKind, SecondFactor};

fn server() -> String {
    std::env::var("ADDESK_TEST_SERVER").unwrap_or_else(|_| "http://127.0.0.1:8787".into())
}

/// A device with a fresh identity (in a temporary folder).
async fn device() -> AccountClient {
    let n = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    let dir = std::env::temp_dir().join(format!("addesk-acct-test-{n:x}-{}", std::process::id()));
    let identity = Arc::new(DeviceIdentity::load_or_create(&dir).unwrap());
    let _ = std::fs::remove_dir_all(&dir);
    AccountClient::new(&server(), identity)
        .await
        .unwrap_or_else(|e| panic!("{e}; is `npm run dev` running in server/ with the accounts migration applied?"))
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the Worker: `npm run dev` in server/"]
async fn an_account_from_sign_up_to_recovery() {
    let email = format!("flow{}@example.com", std::process::id() as u64 * 1000 + rand_suffix());
    let password = "correct horse battery staple";
    let laptop = device().await;
    let desktop = device().await;

    // Sign up on the laptop: ten recovery codes, shown once.
    let up = laptop.signup(&email, password, "LAPTOP").await.unwrap();
    assert_eq!(up.recovery_codes.len(), 10);

    // A wrong password is refused; the right one signs the desktop in.
    let wrong = desktop.login(&email, "correct horse battery stapler", "DESKTOP", None).await.unwrap_err();
    assert_eq!(wrong.code(), Some(AccountErrorCode::InvalidCredentials), "{wrong}");
    // The wrong attempt started a 1 s back-off.
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let inn = desktop.login(&email.to_uppercase(), password, "DESKTOP", None).await.unwrap();
    assert_eq!(inn.account_id, up.account_id);

    // Both devices are listed, each knows which one it is.
    let list = laptop.devices().await.unwrap().devices;
    assert_eq!(list.len(), 2);
    assert!(list.iter().any(|d| d.device_id == *laptop.device_id() && d.this_device && d.name == "LAPTOP"));
    assert!(list.iter().any(|d| d.device_id == *desktop.device_id() && !d.this_device && d.name == "DESKTOP"));

    // Two-factor: set up, confirm with a code, then required at sign-in.
    let setup = laptop.totp_setup().await.unwrap();
    assert!(setup.otpauth_uri.starts_with("otpauth://totp/ADdesk:"));
    laptop.totp_confirm(&totp_now(&setup.secret, 0).unwrap()).await.unwrap();
    assert!(laptop.status().await.unwrap().two_factor);
    let phone = device().await;
    let need = phone.login(&email, password, "PHONE", None).await.unwrap_err();
    assert_eq!(need.code(), Some(AccountErrorCode::SecondFactorRequired), "{need}");
    // The next time step's code (the confirming one is used up).
    let code = totp_now(&setup.secret, 1).unwrap();
    phone.login(&email, password, "PHONE", Some(SecondFactor::Totp { code })).await.unwrap();

    // The laptop signs the phone out.
    laptop.logout(Some(phone.device_id().clone())).await.unwrap();
    let gone = phone.status().await.unwrap_err();
    assert_eq!(gone.code(), Some(AccountErrorCode::Unauthorized), "{gone}");

    // Forgot the password: recover on a new PC with a recovery code (typed
    // in capitals with spaces); every other device is signed out.
    let new_pc = device().await;
    let typed = up.recovery_codes[0].to_uppercase().replace('-', " ");
    let rec = new_pc.recover(&email, &typed, "a brand new password", "NEW-PC").await.unwrap();
    assert_eq!(rec.recovery_codes_left, 9);
    assert_eq!(laptop.status().await.unwrap_err().code(), Some(AccountErrorCode::Unauthorized));
    assert_eq!(desktop.status().await.unwrap_err().code(), Some(AccountErrorCode::Unauthorized));
    let status = new_pc.status().await.unwrap();
    assert_eq!((status.devices, status.two_factor, status.recovery_codes_left), (1, true, 9));

    // The activity log tells the story, newest first.
    let kinds: Vec<ActivityKind> = new_pc.activity().await.unwrap().entries.iter().map(|e| e.kind).collect();
    println!("activity: {kinds:?}");
    assert_eq!(kinds.first(), Some(&ActivityKind::Recovered));
    for k in [ActivityKind::SignedUp, ActivityKind::SignInFailed, ActivityKind::SignedIn, ActivityKind::TwoFactorOn, ActivityKind::DeviceRemoved] {
        assert!(kinds.contains(&k), "no {k:?} in the log");
    }
}

fn rand_suffix() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().subsec_nanos() as u64 % 1000
}
