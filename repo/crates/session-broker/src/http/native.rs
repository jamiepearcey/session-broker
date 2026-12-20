//! Broker-owned accounts. No upstream grant exists for these sessions (ADR-0020).
use super::{admin, auth, guards, AppState};
use crate::{
    oauth::{random_id, UpstreamTokens},
    store::crypto,
};
use argon2::{password_hash::SaltString, Argon2, PasswordHash, PasswordHasher, PasswordVerifier};
use axum::{
    extract::{Extension, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    path::Path,
    sync::{Arc, Mutex},
};
use totp_rs::{Algorithm, TOTP};
use webauthn_rs::prelude::*;

const SCHEMA: &str =
    "CREATE TABLE IF NOT EXISTS accounts(name TEXT PRIMARY KEY, data TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS account_audit(at INTEGER, subject TEXT, action TEXT);";
const DENIED: &str = "Check your sign-in details and try again.";
const BUSY: &str = "Sign-in is busy. Try again shortly.";
const EXPIRED: &str = "This request expired. Restart sign-in.";
const STORE: &str = "Account storage unavailable.";
/// The longest wait after failures, in seconds.
const MAX_WAIT: i64 = 300;
type Result<T> = std::result::Result<T, &'static str>;

#[derive(Clone)]
pub struct Native(Arc<Mutex<Accounts>>, Arc<std::sync::atomic::AtomicBool>);
struct Accounts {
    db: Connection,
    web: Option<Webauthn>,
    attempts: HashMap<String, Attempt>,
    dummy: String,
}
struct Attempt {
    until: i64,
    destination: Option<String>,
    nonce: String,
    step: Step,
}
enum Step {
    Start,
    Factor(String),
    Login(String, PasskeyAuthentication),
    Manage(String),
    Register(String, PasskeyRegistration),
    Setup(String, Vec<u8>),
}
#[derive(Serialize, Deserialize, Default)]
struct Account {
    id: String,
    name: String,
    password: String,
    invitation: String,
    expires: i64,
    totp: Vec<u8>,
    last: i64,
    keys: Vec<Passkey>,
    failures: u32,
    retry: i64,
    required: bool,
    disabled: bool,
}
fn hash(password: &str) -> Result<String> {
    let mut salt = [0; 16];
    crate::token::fill_random(&mut salt);
    let salt = SaltString::encode_b64(&salt).map_err(|_| STORE)?;
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|p| p.to_string())
        .map_err(|_| STORE)
}
fn verify(hash: &str, input: &str) -> bool {
    PasswordHash::new(hash).is_ok_and(|h| {
        Argon2::default()
            .verify_password(input.as_bytes(), &h)
            .is_ok()
    })
}
fn valid_name(s: &str) -> bool {
    (2..=64).contains(&s.len())
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-@".contains(&c))
}
impl Native {
    pub fn open(
        path: &Path,
        origin: &str,
    ) -> std::result::Result<Self, Box<dyn std::error::Error>> {
        let db = Connection::open(path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        }
        db.execute_batch(SCHEMA)?;
        let url = Url::parse(origin)?;
        if url.scheme() != "https"
            && !(url.scheme() == "http"
                && (url.domain() == Some("localhost") || url.domain().is_none()))
        {
            return Err("Passkeys need an HTTPS origin or localhost".into());
        }
        let web = url
            .domain()
            .and_then(|domain| WebauthnBuilder::new(domain, &url).ok())
            .and_then(|b| b.rp_name("Quant Workbench").build().ok());
        let enabled: bool = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM accounts WHERE json_extract(data,'$.disabled')=0)",
            [],
            |row| row.get(0),
        )?;
        Ok(Self(
            Arc::new(Mutex::new(Accounts {
                db,
                web,
                attempts: HashMap::new(),
                dummy: hash(&random_id())?,
            })),
            Arc::new(std::sync::atomic::AtomicBool::new(enabled)),
        ))
    }
    pub(super) fn enabled(&self) -> bool {
        self.1.load(std::sync::atomic::Ordering::Acquire)
    }
}
impl Accounts {
    fn load(&self, name: &str) -> Result<Option<Account>> {
        let data: Option<String> = self
            .db
            .query_row("SELECT data FROM accounts WHERE name=?", [name], |r| {
                r.get(0)
            })
            .optional()
            .map_err(|_| STORE)?;
        data.map(|s| serde_json::from_str(&s).map_err(|_| STORE))
            .transpose()
    }
    fn save(&mut self, a: &Account, action: &str, now: i64) -> Result<()> {
        let tx = self.db.transaction().map_err(|_| STORE)?;
        tx.execute(
            "INSERT OR REPLACE INTO accounts VALUES(?,?)",
            params![a.name, serde_json::to_string(a).map_err(|_| STORE)?],
        )
        .map_err(|_| STORE)?;
        tx.execute(
            "INSERT INTO account_audit VALUES(?,?,?)",
            params![now, a.id, action],
        )
        .map_err(|_| STORE)?;
        tx.commit().map_err(|_| STORE)
    }
    fn administer(&mut self, v: Value, now: i64) -> Result<Value> {
        let name = field(&v, "name").to_ascii_lowercase();
        if !v.is_null() {
            if !valid_name(&name) {
                return Err("Use 2–64 letters, numbers or . _ @ - for the username.");
            }
            let prior = self.load(&name)?;
            match field(&v, "action") {
                "invite" => {
                    let code = field(&v, "code");
                    if code.len() != 64 || !code.bytes().all(|c| c.is_ascii_hexdigit()) {
                        return Err("Invalid invitation.");
                    }
                    let mut a = prior.unwrap_or_else(|| Account {
                        id: format!("native|{}", Uuid::new_v4()),
                        name: name.clone(),
                        ..Default::default()
                    });
                    if !a.password.is_empty() || a.disabled {
                        return Err("That account already exists.");
                    }
                    a.invitation = hash(code)?;
                    a.expires = now + 1800;
                    // A reissued code never drops a requirement the first one set.
                    a.required |= v["required"] == true;
                    self.save(&a, "invited", now)?;
                }
                "disable" | "enable" => {
                    let mut a = prior.ok_or("Unknown account.")?;
                    a.disabled = field(&v, "action") == "disable";
                    if !a.disabled {
                        a.failures = 0;
                        a.retry = 0;
                    }
                    self.save(&a, field(&v, "action"), now)?;
                    self.attempts.clear();
                }
                _ => return Err("Unknown account action."),
            }
        }
        let mut stmt = self
            .db
            .prepare("SELECT data FROM accounts ORDER BY name")
            .map_err(|_| STORE)?;
        let mut list = vec![];
        for row in stmt
            .query_map([], |r| r.get::<_, String>(0))
            .map_err(|_| STORE)?
        {
            let a: Account = serde_json::from_str(&row.map_err(|_| STORE)?).map_err(|_| STORE)?;
            list.push(json!({"name":a.name,"sub":a.id,"pending":a.password.is_empty(),"disabled":a.disabled,"required":a.required,"totp":!a.totp.is_empty(),"passkeys":a.keys.len()}));
        }
        Ok(json!({"accounts":list,"passkeys":self.web.is_some()}))
    }
}
fn field<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or_default()
}
fn error(message: &str) -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(json!({"error":"account_refused","detail":message})),
    )
        .into_response()
}
pub(super) async fn admin_route(
    State(state): State<admin::AdminState>,
    guards::PeerAddr(peer): guards::PeerAddr,
    headers: HeaderMap,
    Extension(native): Extension<Native>,
    body: axum::body::Bytes,
) -> Response {
    if let Err(r) = admin::authorised(&state, &headers, peer.as_ref()) {
        return *r;
    }
    let v = if body.is_empty() {
        Value::Null
    } else {
        match serde_json::from_slice(&body) {
            Ok(v) => v,
            Err(_) => return error("Invalid request."),
        }
    };
    let now = state.clock.now().secs();
    match tokio::task::spawn_blocking(move || {
        let mut db = native.0.lock().map_err(|_| STORE)?;
        let list = db.administer(v, now)?;
        native.1.store(
            list["accounts"]
                .as_array()
                .is_some_and(|rows| rows.iter().any(|r| r["disabled"] == false)),
            std::sync::atomic::Ordering::Release,
        );
        Ok(list)
    })
    .await
    {
        Ok(Ok(v)) => Json(v).into_response(),
        Ok(Err(e)) => error(e),
        Err(_) => error(STORE),
    }
}

fn same_origin(state: &AppState, headers: &HeaderMap) -> bool {
    guards::require_same_origin(
        headers,
        &state.config.origin,
        guards::AllowDirectNavigation::No,
    )
    .is_ok()
        && headers.get(header::ORIGIN).and_then(|h| h.to_str().ok())
            == Some(state.config.origin.as_str())
}

// Workbench owns the entire screen. Only a one-use transaction cookie and a
// binding nonce travel over this API. The desktop sidecar holds both privately.
pub(super) async fn start(
    State(state): State<AppState>,
    Extension(native): Extension<Native>,
    guards::PeerAddr(peer): guards::PeerAddr,
    headers: HeaderMap,
    Json(request): Json<Value>,
) -> Response {
    if !same_origin(&state, &headers) {
        return StatusCode::FORBIDDEN.into_response();
    }
    if let Some(limit) = &state.rate_limit {
        if let Some(response) = limit.check(peer.as_ref(), &headers, "login") {
            return response;
        }
    }
    let destination = match request.get("attempt") {
        None => None,
        Some(Value::String(id)) => {
            let path = format!("/auth/desktop?attempt={id}");
            if super::desktop::attempt_of(Some(&path)).is_none() {
                return error(DENIED);
            }
            Some(path)
        }
        _ => return error(DENIED),
    };
    let Ok(mut a) = native.0.try_lock() else {
        return error(BUSY);
    };
    let now = state.clock.now().secs();
    a.attempts.retain(|_, t| t.until > now);
    if a.attempts.len() >= 512 {
        return error(BUSY);
    }
    let id = random_id();
    let nonce = random_id();

    a.attempts.insert(
        id.clone(),
        Attempt {
            until: now + 300,
            nonce: nonce.clone(),
            destination,
            step: Step::Start,
        },
    );
    let mut r = Json(json!({"nonce":nonce,"passkeys":a.web.is_some()})).into_response();
    auth::append_cookie(&mut r, auth::txn_cookie(&state.config, &id, 300));
    r
}

enum Reply {
    Next(Step, Value),
    Signed(String),
}
fn totp(secret: Vec<u8>, name: &str) -> Result<TOTP> {
    TOTP::new(
        Algorithm::SHA1,
        6,
        0,
        30,
        secret,
        Some("Quant Workbench".into()),
        name.into(),
    )
    .map_err(|_| STORE)
}
/// The 30-second step `code` belongs to: this one or a neighbour, for a clock a little off, and later than
/// `last`, the step of the newest code that worked, so that each code works once.
fn code_step(secret: Vec<u8>, name: &str, code: &str, now: i64, last: i64) -> Result<Option<i64>> {
    let generator = totp(secret, name)?;
    let step = now / 30;
    Ok((step - 1..=step + 1)
        .find(|at| *at > last && *at >= 0 && generator.check(code, (*at * 30) as u64)))
}
/// What the wait after failures holds back: guessing a password, an invitation or a code. A passkey cannot be
/// guessed, so somebody else's failures never keep its owner out.
fn guessable(step: &Step, action: &str) -> bool {
    matches!((step, action), (Step::Start, "password" | "activate") | (Step::Factor(_), _))
}
fn check_password(p: &str) -> Result<()> {
    if p.chars().count() < 15 || p.len() > 512 {
        Err("Use at least 15 characters and at most 512 bytes.")
    } else {
        Ok(())
    }
}
impl Accounts {
    fn advance(&mut self, step: Step, v: &Value, now: i64) -> Result<Reply> {
        let action = field(v, "action");
        let name = match &step {
            Step::Start => field(v, "name").to_ascii_lowercase(),
            Step::Login(n, _)
            | Step::Register(n, _)
            | Step::Manage(n)
            | Step::Setup(n, _)
            | Step::Factor(n) => n.clone(),
        };
        if !valid_name(&name) {
            return Err(DENIED);
        }
        let password = field(v, "password");
        // Every refusal of a password costs one hash, so its time does not tell an unknown, blocked,
        // locked or not yet activated account from a wrong password.
        let refuse = || {
            if action == "password" || action == "activate" {
                verify(&self.dummy, password);
            }
            Err(DENIED)
        };
        let Some(mut a) = self.load(&name)? else {
            return refuse();
        };
        if a.disabled || (a.retry > now && guessable(&step, action)) {
            return refuse();
        }
        let web = || {
            self.web
                .as_ref()
                .ok_or("Passkeys require a supported HTTPS domain or localhost.")
        };
        let code = field(v, "code");
        let mut change = "signed_in";
        let accepted = match (step, action) {
            (Step::Start, "activate") if a.password.is_empty() && a.expires > now => {
                if verify(&a.invitation, code) {
                    check_password(password)?;
                    a.password = hash(password)?;
                    a.invitation.clear();
                    change = "activated";
                    true
                } else {
                    false
                }
            }
            (Step::Start, "password") if !a.password.is_empty() => {
                if verify(&a.password, password) {
                    if !a.totp.is_empty() {
                        return Ok(Reply::Next(Step::Factor(name), json!({"step":"factor"})));
                    }
                    true
                } else {
                    false
                }
            }
            (Step::Factor(_), "factor") => {
                let secret = crypto::open(&a.totp, a.id.as_bytes()).map_err(|_| STORE)?;
                if let Some(at) = code_step(secret, &name, code, now, a.last)? {
                    a.last = at;
                    true
                } else {
                    false
                }
            }
            (Step::Start, "passkey") if !a.keys.is_empty() => {
                let (options, state) = web()?
                    .start_passkey_authentication(&a.keys)
                    .map_err(|_| DENIED)?;
                return Ok(Reply::Next(
                    Step::Login(name, state),
                    json!({"step":"assert","options":options}),
                ));
            }
            (Step::Login(_, state), "assert") => {
                let assertion =
                    serde_json::from_value(v["credential"].clone()).map_err(|_| DENIED)?;
                if let Ok(result) = web()?.finish_passkey_authentication(&assertion, &state) {
                    result.user_verified()
                        && a.keys
                            .iter_mut()
                            .any(|k| k.update_credential(&result).is_some())
                } else {
                    false
                }
            }
            (Step::Manage(_), "continue") => return Ok(Reply::Signed(a.id)),
            (Step::Manage(_), "add") if a.keys.len() < 10 => {
                let id = Uuid::parse_str(a.id.trim_start_matches("native|")).map_err(|_| STORE)?;
                let exclude = a.keys.iter().map(|k| k.cred_id().clone()).collect();
                let (options, state) = web()?
                    .start_passkey_registration(id, &name, &name, Some(exclude))
                    .map_err(|_| DENIED)?;
                return Ok(Reply::Next(
                    Step::Register(name, state),
                    json!({"step":"register","options":options}),
                ));
            }
            (Step::Register(_, state), "register") => {
                let credential =
                    serde_json::from_value(v["credential"].clone()).map_err(|_| DENIED)?;
                let key = web()?
                    .finish_passkey_registration(&credential, &state)
                    .map_err(|_| DENIED)?;
                a.keys.push(key);
                change = "passkey_added";
                true
            }
            (Step::Manage(_), "setup") if a.totp.is_empty() => return Self::setup(name),
            (Step::Setup(_, secret), "confirm") if a.totp.is_empty() => {
                if let Some(at) = code_step(secret.clone(), &name, code, now, 0)? {
                    a.totp = crypto::seal(&secret, a.id.as_bytes());
                    a.last = at;
                    change = "authenticator_added";
                    true
                } else {
                    false
                }
            }
            (Step::Manage(_), "remove_keys") => {
                a.keys.clear();
                change = "passkeys_removed";
                true
            }
            (Step::Manage(_), "remove_totp") if !a.required => {
                a.totp.clear();
                change = "authenticator_removed";
                true
            }
            (Step::Manage(_), "change") => {
                check_password(password)?;
                a.password = hash(password)?;
                change = "password_changed";
                true
            }
            _ => return refuse(),
        };
        if !accepted {
            a.failures = a.failures.saturating_add(1);
            if a.failures >= 5 {
                // Short on purpose: anybody who can reach the port can make an account wait.
                a.retry = now + (30_i64 << (a.failures - 5).min(4)).min(MAX_WAIT);
            }
            self.save(&a, "refused", now)?;
            return Err(DENIED);
        }
        a.failures = 0;
        a.retry = 0;
        self.save(&a, change, now)?;
        if change != "signed_in" {
            // An already open management ceremony must not restore a removed factor.
            self.attempts.retain(|_, t| match &t.step {
                Step::Start => true,
                Step::Login(n, _)
                | Step::Register(n, _)
                | Step::Manage(n)
                | Step::Setup(n, _)
                | Step::Factor(n) => n != &name,
            });
        }
        if a.required && a.totp.is_empty() {
            return Self::setup(name);
        }
        if change != "signed_in" || v["manage"] == true {
            return Ok(Reply::Next(
                Step::Manage(name),
                json!({"step":"manage","totp":!a.totp.is_empty(),"keys":a.keys.len(),"required":a.required,"webauthn":self.web.is_some()}),
            ));
        }
        Ok(Reply::Signed(a.id))
    }
    fn setup(name: String) -> Result<Reply> {
        let mut secret = vec![0; 20];
        crate::token::fill_random(&mut secret);
        let key = totp(secret.clone(), &name)?.get_secret_base32();
        Ok(Reply::Next(
            Step::Setup(name, secret),
            json!({"step":"setup","key":key}),
        ))
    }
}

pub(super) async fn submit(
    State(state): State<AppState>,
    Extension(native): Extension<Native>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    if !same_origin(&state, &headers) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Some(id) =
        guards::cookie(&headers, auth::txn_cookie_name(&state.config)).map(str::to_owned)
    else {
        return error(EXPIRED);
    };
    let Ok(v) = serde_json::from_slice::<Value>(&body) else {
        return error(DENIED);
    };
    let now = state.clock.now();
    let result = tokio::task::spawn_blocking(move || {
        // Bound memory-hard work. Never queue an unbounded number of password checks.
        let mut a = native.0.try_lock().map_err(|_| BUSY)?;
        let Some(mut t) = a.attempts.remove(&id) else {
            return Err(EXPIRED);
        };
        if t.until <= now.secs() || field(&v, "nonce") != t.nonce {
            return Err(EXPIRED);
        }
        match a.advance(t.step, &v, now.secs())? {
            Reply::Next(step, value) => {
                t.step = step;
                a.attempts.insert(id, t);
                Ok(Json(value).into_response())
            }
            Reply::Signed(sub) => {
                // The durable custody parent exists for the session FK only. No bearer
                // is issued, returned by /internal/token or scheduled for refresh.
                let tokens = UpstreamTokens {
                    sub,
                    provider_id: "native".into(),
                    access_token: String::new(),
                    refresh_token: None,
                    expires_at: now,
                    scope: None,
                };
                let r = auth::success_response(&state, tokens, t.destination, now);
                let destination = r
                    .headers()
                    .get(header::LOCATION)
                    .and_then(|h| h.to_str().ok())
                    .ok_or(STORE)?;
                if destination != "/" && super::desktop::attempt_of(Some(destination)).is_none() {
                    return Err(STORE);
                }
                let mut reply = Json(json!({"step":"done"})).into_response();
                for h in r.headers().get_all(header::SET_COOKIE) {
                    reply.headers_mut().append(header::SET_COOKIE, h.clone());
                }
                auth::append_cookie(&mut reply, auth::txn_cookie(&state.config, "", 0));
                Ok(reply)
            }
        }
    })
    .await;
    match result {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => error(e),
        Err(_) => error(STORE),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn accounts() -> Accounts {
        crypto::init_ephemeral();
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(SCHEMA).unwrap();
        Accounts {
            db,
            web: None,
            attempts: HashMap::new(),
            dummy: hash("unused").unwrap(),
        }
    }
    #[test]
    fn mandatory_enrolment_precedes_session_and_a_code_cannot_be_replayed() {
        let mut db = accounts();
        let code = "a".repeat(64);
        let password = "a long test password";
        let listing = db
            .administer(
                json!({"action":"invite","name":"Ada","code":code,"required":true}),
                100,
            )
            .unwrap();
        assert!(!listing.to_string().contains(&code));
        let activate = json!({"action":"activate","name":"ada","password":password,"code":code});
        assert!(db.advance(Step::Start, &activate, 1900).is_err());
        let Reply::Next(Step::Setup(name, key), _) =
            db.advance(Step::Start, &activate, 110).unwrap()
        else {
            panic!("no session before a verified code")
        };
        assert!(db.advance(Step::Start, &activate, 111).is_err());
        let generator = totp(key.clone(), &name).unwrap();
        let confirm = json!({"action":"confirm","code":generator.generate(120)});
        let Reply::Next(Step::Manage(_), _) = db
            .advance(Step::Setup(name.clone(), key.clone()), &confirm, 120)
            .unwrap()
        else {
            panic!("enrolment failed")
        };
        assert_ne!(db.load("ada").unwrap().unwrap().totp, key);
        assert!(db
            .advance(
                Step::Manage(name.clone()),
                &json!({"action":"remove_totp"}),
                121
            )
            .is_err());
        let login = json!({"action":"password","name":"ada","password":password});
        assert!(matches!(
            db.advance(Step::Start, &login, 122),
            Ok(Reply::Next(Step::Factor(_), _))
        ));
        let factor = json!({"action":"factor","code":generator.generate(150)});
        assert!(matches!(
            db.advance(Step::Factor(name.clone()), &factor, 150),
            Ok(Reply::Signed(_))
        ));
        assert!(db.advance(Step::Factor(name), &factor, 151).is_err());
        db.administer(json!({"action":"disable","name":"ada"}), 152)
            .unwrap();
        assert!(db.advance(Step::Start, &login, 153).is_err());
    }
    #[test]
    fn five_wrong_passwords_lock_the_account_for_a_while_and_a_right_one_resets_the_count() {
        let mut db = accounts();
        let (code, password) = ("b".repeat(64), "another long test password");
        db.administer(json!({"action":"invite","name":"bob","code":code,"required":false}), 100)
            .unwrap();
        let login = |p: &str| json!({"action":"password","name":"bob","password":p});
        assert!(db.advance(Step::Start, &login(password), 101).is_err(), "not activated yet");
        db.advance(
            Step::Start,
            &json!({"action":"activate","name":"bob","password":password,"code":code}),
            102,
        )
        .unwrap();
        for at in 110..115 {
            assert!(db.advance(Step::Start, &login("wrong"), at).is_err());
        }
        assert!(db.advance(Step::Start, &login(password), 115).is_err(), "locked");
        assert_eq!(db.load("bob").unwrap().unwrap().failures, 5, "a try while locked is not counted");
        assert!(matches!(db.advance(Step::Start, &login(password), 145), Ok(Reply::Signed(_))));
        assert_eq!(db.load("bob").unwrap().unwrap().failures, 0);

        // However many failures, the wait stays short, and an administrator can end it.
        let mut at = 1000;
        for _ in 0..20 {
            assert!(db.advance(Step::Start, &login("wrong"), at).is_err());
            let wait = db.load("bob").unwrap().unwrap().retry - at;
            assert!(wait <= MAX_WAIT, "{wait}");
            at += MAX_WAIT;
        }
        assert!(db.advance(Step::Start, &login(password), at - 1).is_err(), "locked again");
        db.administer(json!({"action":"enable","name":"bob"}), at - 1).unwrap();
        assert!(matches!(db.advance(Step::Start, &login(password), at - 1), Ok(Reply::Signed(_))));
    }
    #[test]
    fn the_wait_holds_back_guesses_and_never_a_passkey_or_an_open_ceremony() {
        let name = || "bob".to_string();
        assert!(guessable(&Step::Start, "password"));
        assert!(guessable(&Step::Start, "activate"));
        assert!(guessable(&Step::Factor(name()), "factor"));
        assert!(!guessable(&Step::Start, "passkey"));
        assert!(!guessable(&Step::Manage(name()), "continue"));
    }
    #[test]
    fn a_code_of_a_neighbouring_step_works_and_no_code_works_twice() {
        let secret = vec![7; 20];
        let code = |at: u64| totp(secret.clone(), "bob").unwrap().generate(at);
        let step = |c: &str, now, last| code_step(secret.clone(), "bob", c, now, last).unwrap();
        assert_eq!(step(&code(300), 330, 0), Some(10), "thirty seconds behind");
        assert_eq!(step(&code(330), 300, 0), Some(11), "thirty seconds ahead");
        assert_eq!(step(&code(300), 330, 10), None, "used, then shown again in the next step");
        assert_eq!(step(&code(300), 360, 0), None, "two steps old");
    }
    #[test]
    fn a_reissued_invitation_keeps_the_authenticator_requirement() {
        let mut db = accounts();
        for (code, required) in [("c", true), ("d", false)] {
            db.administer(json!({"action":"invite","name":"cy","code":code.repeat(64),"required":required}), 100)
                .unwrap();
        }
        assert!(db.load("cy").unwrap().unwrap().required);
    }
}
