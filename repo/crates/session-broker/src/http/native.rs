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
/// Creates the tables, and adds the `actor` column to an account audit written before it existed.
fn prepare(db: &Connection) -> rusqlite::Result<()> {
    db.execute_batch(SCHEMA)?;
    let has_actor: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('account_audit') WHERE name='actor')",
        [],
        |r| r.get(0),
    )?;
    if !has_actor {
        db.execute_batch("ALTER TABLE account_audit ADD COLUMN actor TEXT")?;
    }
    Ok(())
}
const DENIED: &str = "Check your sign-in details and try again.";
const BUSY: &str = "Sign-in is busy. Try again shortly.";
const EXPIRED: &str = "This request expired. Restart sign-in.";
const STORE: &str = "Account storage unavailable.";
const NO_FACTOR: &str =
    "This account has no authenticator. Ask an administrator of this installation.";
/// How long an offered password reset can be used, in seconds (ADR-0022).
const RESET_LIFE: i64 = 600;
/// The longest wait after failures, in seconds.
const MAX_WAIT: i64 = 300;
/// Sign-in requests admitted at once from one source, and in all. Admitted requests wait their turn for the
/// account store; more than this answer busy at once, so one source never holds every place.
const PER_SOURCE: usize = 4;
const IN_FLIGHT: usize = 32;
/// Open sign-ins one source may hold, and in all.
const OPEN_PER_SOURCE: usize = 64;
const OPEN: usize = 512;
/// The actor recorded for a step of a sign-in that is not complete.
const UNVERIFIED: &str = "unverified";
type Result<T> = std::result::Result<T, &'static str>;

#[derive(Clone)]
pub struct Native(
    Arc<Mutex<Accounts>>,
    Arc<std::sync::atomic::AtomicBool>,
    Arc<Admission>,
);
/// Keep native account mutations ordered with the associated grant decision.
/// Call only on a blocking worker. The account audit is append-only.
pub(super) fn with_account_revision<T>(
    native: Option<&Native>,
    run: impl FnOnce(i64) -> T,
) -> Result<T> {
    let Some(native) = native else {
        return Ok(run(0));
    };
    let accounts = native.0.lock().map_err(|_| STORE)?;
    Ok(run(account_revision(&accounts)?))
}

fn account_revision(accounts: &Accounts) -> Result<i64> {
    accounts.db.query_row(
        "SELECT COALESCE(MAX(rowid),0) FROM account_audit WHERE action IN ('disable','enable','invited','activated')",
        [], |row| row.get(0)).map_err(|_| STORE)
}

struct Accounts {
    db: Connection,
    web: Option<Webauthn>,
    attempts: HashMap<String, Attempt>,
    dummy: String,
    /// Subjects whose open sessions end, with why; drained by the caller after each change.
    ends: Vec<(String, crate::session::KillReason)>,
}
/// Counts the sign-in requests in progress per source (see [`PER_SOURCE`]).
#[derive(Default)]
struct Admission(Mutex<HashMap<String, usize>>);
/// One admitted request; dropping it frees the place.
struct Pass(Arc<Admission>, String);
impl Admission {
    fn admit(self: &Arc<Self>, source: &str) -> Option<Pass> {
        let mut held = self.0.lock().ok()?;
        if held.values().sum::<usize>() >= IN_FLIGHT
            || held.get(source).copied().unwrap_or(0) >= PER_SOURCE
        {
            return None;
        }
        *held.entry(source.to_owned()).or_default() += 1;
        Some(Pass(self.clone(), source.to_owned()))
    }
}
impl Drop for Pass {
    fn drop(&mut self) {
        if let Ok(mut held) = self.0 .0.lock() {
            if let Some(n) = held.get_mut(&self.1) {
                *n -= 1;
                if *n == 0 {
                    held.remove(&self.1);
                }
            }
        }
    }
}
/// The client a sign-in request is counted against: the rate limiter's client key when one resolves, else the
/// transport peer. Behind an edge without a configured client-IP header, the edge is one source.
fn source(state: &AppState, peer: Option<&std::net::SocketAddr>, headers: &HeaderMap) -> String {
    state
        .rate_limit
        .as_ref()
        .and_then(|l| l.source.key(peer, headers))
        .or_else(|| peer.map(|p| p.ip().to_string()))
        .unwrap_or_default()
}
struct Attempt {
    source: String,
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
    /// A password reset waiting for the authenticator code (ADR-0022).
    Reset(String, Pending),
    /// A password reset waiting for a passkey, for an account without an authenticator.
    ResetKey(String, Pending, PasskeyAuthentication),
}
/// A reset whose one-time value was accepted: the new password's hash, and the stored hash of the value it
/// answered, so that a replaced or used reset cannot be finished.
struct Pending {
    password: String,
    offer: String,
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
    /// Hash of an offered one-time reset value, and when it stops working. Absent in older rows.
    #[serde(default)]
    reset: String,
    #[serde(default)]
    reset_expires: i64,
}
impl Account {
    /// Whether the reset that stored `offer` can still be finished.
    fn resettable(&self, offer: &str, now: i64) -> bool {
        !self.reset.is_empty() && self.reset == offer && self.reset_expires > now
    }
    /// Sets the password a finished reset carried. The reset works once.
    fn finish_reset(&mut self, pending: Pending) {
        self.password = pending.password;
        self.reset.clear();
        self.reset_expires = 0;
    }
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
        prepare(&db)?;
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
                ends: Vec::new(),
            })),
            Arc::new(std::sync::atomic::AtomicBool::new(enabled)),
            Arc::default(),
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
    fn save(&mut self, a: &Account, action: &str, actor: &str, now: i64) -> Result<()> {
        let tx = self.db.transaction().map_err(|_| STORE)?;
        tx.execute(
            "INSERT OR REPLACE INTO accounts VALUES(?,?)",
            params![a.name, serde_json::to_string(a).map_err(|_| STORE)?],
        )
        .map_err(|_| STORE)?;
        tx.execute(
            "INSERT INTO account_audit(at,subject,action,actor) VALUES(?,?,?,?)",
            params![now, a.id, action, actor],
        )
        .map_err(|_| STORE)?;
        tx.commit().map_err(|_| STORE)
    }
    /// Lists the accounts, after applying the change in `v` when there is one. `actor` names who asked.
    fn administer(&mut self, v: Value, actor: &str, now: i64) -> Result<Value> {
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
                    self.save(&a, "invited", actor, now)?;
                }
                "disable" | "enable" => {
                    let mut a = prior.ok_or("Unknown account.")?;
                    a.disabled = field(&v, "action") == "disable";
                    if !a.disabled {
                        a.failures = 0;
                        a.retry = 0;
                    } else if !a.password.is_empty() && !self.another_active(&name)? {
                        return Err("Another active account must remain enabled.");
                    }
                    self.save(&a, field(&v, "action"), actor, now)?;
                    self.attempts.clear();
                    if a.disabled {
                        self.ends
                            .push((a.id.clone(), crate::session::KillReason::AdminRevoked));
                    }
                }
                "reset" => {
                    let code = field(&v, "code");
                    if code.len() != 64 || !code.bytes().all(|c| c.is_ascii_hexdigit()) {
                        return Err("Invalid reset.");
                    }
                    let mut a = prior.ok_or("Unknown account.")?;
                    if a.password.is_empty() || a.disabled {
                        return Err("That account is not active.");
                    }
                    if a.totp.is_empty() && a.keys.is_empty() {
                        return Err(NO_FACTOR);
                    }
                    // The password stays: a reset that is never finished changes nothing.
                    a.reset = hash(code)?;
                    a.reset_expires = now + RESET_LIFE;
                    self.save(&a, "reset_offered", actor, now)?;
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
            list.push(json!({"name":a.name,"sub":a.id,"pending":a.password.is_empty(),"disabled":a.disabled,"required":a.required,"totp":!a.totp.is_empty(),"passkeys":a.keys.len(),"reset":!a.reset.is_empty() && a.reset_expires > now}));
        }
        Ok(json!({"accounts":list,"passkeys":self.web.is_some()}))
    }
    /// Whether an activated account other than `name` can still sign in.
    fn another_active(&self, name: &str) -> Result<bool> {
        self.db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM accounts WHERE name<>? \
                 AND json_extract(data,'$.disabled')=0 AND json_extract(data,'$.password')<>'')",
                [name],
                |r| r.get(0),
            )
            .map_err(|_| STORE)
    }
    /// Holds a new sign-in for `source`, or refuses when that source or everyone holds the most allowed.
    fn open(&mut self, source: &str, destination: Option<String>, now: i64) -> Result<(String, String)> {
        self.attempts.retain(|_, t| t.until > now);
        if self.attempts.len() >= OPEN
            || self.attempts.values().filter(|t| t.source == source).count() >= OPEN_PER_SOURCE
        {
            return Err(BUSY);
        }
        let (id, nonce) = (random_id(), random_id());
        self.attempts.insert(
            id.clone(),
            Attempt {
                source: source.to_owned(),
                until: now + 300,
                nonce: nonce.clone(),
                destination,
                step: Step::Start,
            },
        );
        Ok((id, nonce))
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
    // The listener is authorised by key above, so the caller's own name for the administrator is recorded as given.
    let actor = headers
        .get("x-admin-actor")
        .and_then(|h| h.to_str().ok())
        .filter(|s| (1..=512).contains(&s.len()) && s.bytes().all(|c| c.is_ascii_graphic()))
        .unwrap_or(admin::ADMIN_ACTOR)
        .to_owned();
    // The key-only operator may still bootstrap a root. A delegated
    // disable can remove the last current administrator.
    if headers.contains_key("x-admin-actor") && field(&v, "action") == "disable"
        && !headers.contains_key(header::IF_MATCH)
    {
        return StatusCode::PRECONDITION_REQUIRED.into_response();
    }
    let mut tags = headers.get_all(header::IF_MATCH).iter();
    let condition = if let Some(raw) = tags.next() {
        if tags.next().is_some() || headers.get_all("x-admin-actor").iter().count() != 1
            || actor == admin::ADMIN_ACTOR
        {
            return StatusCode::BAD_REQUEST.into_response();
        }
        let Ok(tag) = raw.to_str() else { return StatusCode::BAD_REQUEST.into_response() };
        let Some(tenant) = tag.strip_prefix("\"grants.").and_then(|v| v.split_once('.')).map(|p| p.0)
        else { return StatusCode::PRECONDITION_FAILED.into_response() };
        Some((tenant.to_owned(), tag.to_owned()))
    } else {
        None
    };
    let clock = state.clock.now();
    let now = clock.secs();
    let sessions = state.sessions.clone();
    match tokio::task::spawn_blocking(move || {
        let mut db = native.0.lock().map_err(|_| STORE)?;
        if let Some((tenant, tag)) = condition {
            let grants = state.reader.with(|conn| crate::store::repo::grant_revision(conn, &tenant))
                .map_err(|_| STORE)?;
            if tag != admin::grant_tag(&tenant, grants, account_revision(&db)?) {
                return Ok(None);
            }
        }
        let list = db.administer(v, &actor, now);
        for (sub, reason) in db.ends.drain(..) {
            sessions.tombstone_by_subject(&sub, clock, reason);
        }
        let list = list?;
        native.1.store(
            list["accounts"]
                .as_array()
                .is_some_and(|rows| rows.iter().any(|r| r["disabled"] == false)),
            std::sync::atomic::Ordering::Release,
        );
        Ok(Some(list))
    })
    .await
    {
        Ok(Ok(Some(v))) => Json(v).into_response(),
        Ok(Ok(None)) => StatusCode::PRECONDITION_FAILED.into_response(),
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

/// Packaged webviews have no WebAuthn origin. Keep the ceremony on the broker's
/// own loopback origin, with the same native transaction and desktop handoff.
pub(super) async fn passkey_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    axum::extract::Query(query): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> Response {
    let host = headers.get(header::HOST).and_then(|v| v.to_str().ok()).unwrap_or_default();
    let attempt = query.get("attempt").map(String::as_str).unwrap_or_default();
    if !state.config.origin.starts_with("http://localhost:")
        || state.config.origin != format!("http://{host}")
        || super::desktop::attempt_of(Some(&format!("/auth/desktop?attempt={attempt}"))).is_none()
    {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let nonce = random_id();
    let policy = format!("default-src 'none'; script-src 'nonce-{nonce}'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; form-action 'none'; base-uri 'none'");
    let html = include_str!("passkey.html").replace("__NONCE__", &nonce);
    ([
        (header::CACHE_CONTROL, "no-store"),
        (header::REFERRER_POLICY, "no-referrer"),
        (header::CONTENT_SECURITY_POLICY, policy.as_str()),
    ], axum::response::Html(html)).into_response()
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
    let source = source(&state, peer.as_ref(), &headers);
    let Some(pass) = native.2.admit(&source) else {
        return error(BUSY);
    };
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
    let now = state.clock.now().secs();
    let opened = tokio::task::spawn_blocking(move || {
        let _pass = pass;
        let mut a = native.0.lock().map_err(|_| STORE)?;
        let (id, nonce) = a.open(&source, destination, now)?;
        Ok::<_, &'static str>((id, nonce, a.web.is_some()))
    })
    .await;
    let (id, nonce, passkeys) = match opened {
        Ok(Ok(opened)) => opened,
        Ok(Err(e)) => return error(e),
        Err(_) => return error(STORE),
    };
    let mut r = Json(json!({"nonce":nonce,"passkeys":passkeys})).into_response();
    auth::append_cookie(&mut r, auth::txn_cookie(&state.config, &id, 300));
    r
}

enum Reply {
    Next(Step, Value),
    RetryCode(Step),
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
    matches!(
        (step, action),
        (Step::Start, "password" | "activate" | "reset")
            | (Step::Factor(_) | Step::Reset(..), _)
            | (Step::Setup(..), "confirm")
    )
}
fn check_password(p: &str) -> Result<()> {
    if p.chars().count() < 15 || p.len() > 512 {
        Err("Use at least 15 characters and at most 512 bytes.")
    } else {
        Ok(())
    }
}
/// The account a sign-in step is about: the name typed at the start, then the one the ceremony holds.
fn step_name(step: &Step, v: &Value) -> String {
    match step {
        Step::Start => field(v, "name").to_ascii_lowercase(),
        Step::Login(n, _)
        | Step::Register(n, _)
        | Step::Manage(n)
        | Step::Setup(n, _)
        | Step::Reset(n, _)
        | Step::ResetKey(n, ..)
        | Step::Factor(n) => n.clone(),
    }
}
impl Accounts {
    fn advance(&mut self, step: Step, v: &Value, now: i64) -> Result<Reply> {
        let action = field(v, "action");
        let name = step_name(&step, v);
        if !valid_name(&name) {
            return Err(DENIED);
        }
        let password = field(v, "password");
        // Every refusal of a password costs one hash, so its time does not tell an unknown, blocked,
        // locked or not yet activated account from a wrong password.
        let refuse = || {
            if matches!(action, "password" | "activate" | "reset") {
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
        let mut retry_code = None;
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
                    retry_code = Some(Step::Factor(name.clone()));
                    false
                }
            }
            (Step::Start, "reset")
                if !a.password.is_empty() && !a.reset.is_empty() && a.reset_expires > now =>
            {
                if verify(&a.reset, code) {
                    check_password(password)?;
                    let pending = Pending {
                        password: hash(password)?,
                        offer: a.reset.clone(),
                    };
                    // The password changes only after the second factor below is accepted.
                    if !a.totp.is_empty() {
                        return Ok(Reply::Next(
                            Step::Reset(name, pending),
                            json!({"step":"factor"}),
                        ));
                    }
                    if a.keys.is_empty() {
                        return Err(NO_FACTOR);
                    }
                    let (options, state) = web()?
                        .start_passkey_authentication(&a.keys)
                        .map_err(|_| DENIED)?;
                    return Ok(Reply::Next(
                        Step::ResetKey(name, pending, state),
                        json!({"step":"assert","options":options}),
                    ));
                }
                false
            }
            (Step::Reset(_, pending), "factor") if a.resettable(&pending.offer, now) => {
                let secret = crypto::open(&a.totp, a.id.as_bytes()).map_err(|_| STORE)?;
                if let Some(at) = code_step(secret, &name, code, now, a.last)? {
                    a.last = at;
                    a.finish_reset(pending);
                    change = "password_reset";
                    true
                } else {
                    retry_code = Some(Step::Reset(name.clone(), pending));
                    false
                }
            }
            (Step::ResetKey(_, pending, state), "assert") if a.resettable(&pending.offer, now) => {
                let assertion =
                    serde_json::from_value(v["credential"].clone()).map_err(|_| DENIED)?;
                let proven = web()?
                    .finish_passkey_authentication(&assertion, &state)
                    .is_ok_and(|result| {
                        result.user_verified()
                            && a.keys
                                .iter_mut()
                                .any(|k| k.update_credential(&result).is_some())
                    });
                if proven {
                    a.finish_reset(pending);
                    change = "password_reset";
                }
                proven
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
                    retry_code = Some(Step::Setup(name.clone(), secret));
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
            self.save(&a, "refused", UNVERIFIED, now)?;
            if let Some(step) = retry_code.filter(|_| a.retry <= now) {
                return Ok(Reply::RetryCode(step));
            }
            return Err(DENIED);
        }
        a.failures = 0;
        a.retry = 0;
        let actor = a.id.clone();
        self.save(&a, change, &actor, now)?;
        if matches!(
            change,
            "password_changed" | "password_reset" | "passkeys_removed" | "authenticator_removed"
        ) {
            // A session opened with the old credentials ends with them.
            self.ends
                .push((a.id.clone(), crate::session::KillReason::CredentialsChanged));
        }
        if change != "signed_in" {
            // An already open management ceremony must not restore a removed factor.
            self.attempts.retain(|_, t| match &t.step {
                Step::Start => true,
                Step::Login(n, _)
                | Step::Register(n, _)
                | Step::Manage(n)
                | Step::Setup(n, _)
                | Step::Reset(n, _)
                | Step::ResetKey(n, ..)
                | Step::Factor(n) => n != &name,
            });
        }
        if a.required && a.totp.is_empty() {
            return Self::setup(name);
        }
        if change == "password_reset" {
            // The reset is the sign-in: both the one-time value and the second factor were just proven.
            return Ok(Reply::Signed(a.id));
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
    guards::PeerAddr(peer): guards::PeerAddr,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    if !same_origin(&state, &headers) {
        return StatusCode::FORBIDDEN.into_response();
    }
    if let Some(limit) = &state.rate_limit {
        if let Some(response) = limit.check(peer.as_ref(), &headers, "native") {
            return response;
        }
    }
    let Some(pass) = native.2.admit(&source(&state, peer.as_ref(), &headers)) else {
        return error(BUSY);
    };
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
        // Memory-hard work waits its turn here; admission above bounds how many requests wait.
        let _pass = pass;
        let mut a = native.0.lock().map_err(|_| STORE)?;
        let Some(mut t) = a.attempts.remove(&id) else {
            return Err(EXPIRED);
        };
        if t.until <= now.secs() || field(&v, "nonce") != t.nonce {
            return Err(EXPIRED);
        }
        let name = step_name(&t.step, &v);
        let advanced = a.advance(t.step, &v, now.secs());
        for (sub, reason) in a.ends.drain(..) {
            state.sessions.tombstone_by_subject(&sub, now, reason);
        }
        if advanced.as_ref().err() == Some(&DENIED) || matches!(&advanced, Ok(Reply::RetryCode(_))) {
            if let Some(sink) = &state.audit {
                let mut event = crate::audit::Event::new(
                    crate::audit::action::SESSION_SIGN_IN_REFUSED,
                    crate::audit::Outcome::Failure,
                    crate::audit::ActorKind::Anonymous,
                    now,
                )
                .reason("native");
                // Only a name that belongs to an account is recorded: a typed name may be anything.
                if let Some(account) = valid_name(&name).then(|| a.load(&name).ok().flatten()).flatten() {
                    event = event.subject(account.id);
                }
                sink.record(event);
            }
        }
        match advanced? {
            Reply::Next(step, value) => {
                t.step = step;
                a.attempts.insert(id, t);
                Ok(Json(value).into_response())
            }
            Reply::RetryCode(step) => {
                t.step = step;
                a.attempts.insert(id, t);
                Ok((StatusCode::BAD_REQUEST, Json(json!({
                    "error": "invalid_authenticator_code",
                    "detail": "Code not accepted. Try a fresh code from your authenticator."
                }))).into_response())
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
    use crate::audit::{AuditConfig, AuditSink};
    use crate::clock::{TestClock, Timestamp};
    use crate::session::{CustodyId, KillReason, SessionMap, SessionPolicy, Sid};
    use crate::store::{writer::Writer, Reader};
    use axum::body::Body;
    use axum::http::Request;
    use std::sync::atomic::{AtomicU32, Ordering};
    use tower::ServiceExt as _;

    const T0: Timestamp = Timestamp(1_700_000_000);
    const ADMIN_KEY: &str = "an-admin-key-that-is-at-least-32-chars";
    const ORIGIN: &str = "https://app.example.com";
    static SEQ: AtomicU32 = AtomicU32::new(0);

    fn accounts() -> Accounts {
        crypto::init_ephemeral();
        let db = Connection::open_in_memory().unwrap();
        prepare(&db).unwrap();
        Accounts {
            db,
            web: None,
            attempts: HashMap::new(),
            dummy: hash("unused").unwrap(),
            ends: Vec::new(),
        }
    }
    /// An account `name` with `password`, activated.
    fn active(db: &mut Accounts, name: &str, password: &str) -> String {
        let code = "e".repeat(64);
        db.administer(json!({"action":"invite","name":name,"code":code}), "t", 100)
            .unwrap();
        db.advance(
            Step::Start,
            &json!({"action":"activate","name":name,"password":password,"code":code}),
            101,
        )
        .unwrap();
        db.load(name).unwrap().unwrap().id
    }

    /// The public and admin routers over one account store, one session map and a real audit store.
    struct Stack {
        public: axum::Router,
        admin: axum::Router,
        sessions: Arc<SessionMap>,
        reader: Arc<Reader>,
        native: Native,
        _writer: Writer,
    }
    fn stack(burst: Option<u32>) -> Stack {
        stack_at(burst, ORIGIN)
    }

    fn stack_at(burst: Option<u32>, origin: &str) -> Stack {
        let path = std::env::temp_dir().join(format!(
            "session-broker-native-{}-{}.sqlite3",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_file(&path);
        let keyfile = path.with_extension("key");
        let writer = Writer::spawn(crate::store::open(&path, &keyfile).unwrap());
        let reader = Arc::new(Reader::new(crate::store::open(&path, &keyfile).unwrap()));
        let metrics = crate::telemetry::Metrics::new();
        let audit = AuditSink::new(writer.handle(), metrics.clone(), AuditConfig::default());
        let clock: Arc<dyn crate::clock::Clock> = Arc::new(TestClock::new(T0));
        let policy = SessionPolicy::default();
        let sessions = Arc::new(SessionMap::new(policy));
        let native = Native(
            Arc::new(Mutex::new(accounts())),
            Arc::new(std::sync::atomic::AtomicBool::new(true)),
            Arc::default(),
        );
        let rate_limit = burst.map(|burst| guards::RateLimit {
            limiter: Arc::new(crate::ratelimit::Limiter::new(
                crate::ratelimit::Quota::new(burst, 3600),
                100,
            )),
            source: crate::ratelimit::ClientSource::Header("x-forwarded-for".into()),
            metrics: metrics.clone(),
            lane: "public",
        });
        let state = AppState {
            sessions: sessions.clone(),
            clock: clock.clone(),
            config: Arc::new(super::super::HttpConfig::new(origin, &policy).unwrap()),
            custody: None,
            audit: Some(audit.clone()),
            metrics: metrics.clone(),
            rate_limit,
            issuer: None,
        };
        let public = super::super::router(state).layer(Extension(native.clone()));
        let admin = admin::router(admin::AdminState {
            sessions: sessions.clone(),
            reader: reader.clone(),
            writer: writer.handle(),
            clock,
            admin_key: Some(Arc::from(ADMIN_KEY)),
            audit: Some(audit),
            log: None,
            metrics,
            rate_limit: None,
            issuer: None,
            providers: Arc::new(crate::providers::ProviderRegistry::empty("http://localhost/auth/callback")),
        })
        .layer(Extension(native.clone()));
        Stack { public, admin, sessions, reader, native, _writer: writer }
    }
    impl Stack {
        async fn native(&self, path: &str, client: &str, cookie: &str, body: Value) -> Response {
            let request = Request::builder()
                .method("POST")
                .uri(path)
                .header("sec-fetch-site", "same-origin")
                .header("origin", ORIGIN)
                .header("x-forwarded-for", client)
                .header("content-type", "application/json")
                .header("cookie", cookie)
                .body(Body::from(body.to_string()))
                .unwrap();
            self.public.clone().oneshot(request).await.unwrap()
        }
        /// Starts a sign-in for `client`: its transaction cookie and nonce.
        async fn begin(&self, client: &str) -> (String, String) {
            let r = self.native("/auth/native/start", client, "", json!({})).await;
            assert_eq!(r.status(), StatusCode::OK);
            let cookie = r.headers()[header::SET_COOKIE].to_str().unwrap();
            let cookie = cookie.split(';').next().unwrap().to_owned();
            (cookie, body(r).await["nonce"].as_str().unwrap().to_owned())
        }
        async fn account(&self, actor: Option<&str>, change: Value) -> Response {
            let mut request = Request::builder()
                .method("POST")
                .uri("/admin/accounts")
                .header("authorization", format!("Bearer {ADMIN_KEY}"))
                .header("content-type", "application/json");
            if let Some(actor) = actor {
                request = request.header("x-admin-actor", actor);
            }
            let request = request.body(Body::from(change.to_string())).unwrap();
            self.admin.clone().oneshot(request).await.unwrap()
        }
        /// Whether session `sid` was still open (it is ended by asking).
        fn was_open(&self, sid: &str) -> bool {
            self.sessions.tombstone_session(&Sid(sid.into()), T0)
        }
    }
    async fn body(r: Response) -> Value {
        let bytes = axum::body::to_bytes(r.into_body(), 64 * 1024).await.unwrap();
        serde_json::from_slice(&bytes).unwrap_or(Value::Null)
    }

    #[test]
    fn one_source_holds_a_few_places_and_never_all_of_them() {
        let admission = Arc::new(Admission::default());
        let held: Vec<_> = (0..PER_SOURCE).map(|_| admission.admit("a").unwrap()).collect();
        assert!(admission.admit("a").is_none(), "a fifth request from one source waits for none");
        let other = admission.admit("b");
        assert!(other.is_some(), "another source is still admitted");
        drop(held);
        assert!(admission.admit("a").is_some(), "a finished request frees its place");

        let mut db = accounts();
        for _ in 0..OPEN_PER_SOURCE {
            db.open("a", None, 100).unwrap();
        }
        assert_eq!(db.open("a", None, 100).err(), Some(BUSY));
        assert!(db.open("b", None, 100).is_ok(), "one source's open sign-ins leave room for others");
        assert!(db.open("a", None, 401).is_ok(), "expired sign-ins are no longer held");
    }

    #[tokio::test]
    async fn desktop_passkey_page_requires_the_configured_localhost_and_a_valid_attempt() {
        let local = stack_at(None, "http://localhost:21000");
        let hosted = stack(None);
        let attempt = "a".repeat(43);
        for (stack, host, id, expected) in [
            (&local, "localhost:21000", attempt.as_str(), StatusCode::OK),
            (&local, "localhost:21000", "short", StatusCode::BAD_REQUEST),
            (&local, "localhost:21001", &attempt, StatusCode::BAD_REQUEST),
            (&hosted, "app.example.com", &attempt, StatusCode::BAD_REQUEST),
        ] {
            let request = Request::builder()
                .uri(format!("/auth/desktop-passkey?attempt={id}"))
                .header("host", host)
                .body(Body::empty())
                .unwrap();
            let response = stack.public.clone().oneshot(request).await.unwrap();
            assert_eq!(response.status(), expected);
            if expected == StatusCode::OK {
                assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
                let policy = response.headers()[header::CONTENT_SECURITY_POLICY].to_str().unwrap();
                assert!(policy.contains("frame-ancestors 'none'"));
                assert!(policy.contains("script-src 'nonce-"));
            }
        }
    }

    #[tokio::test]
    async fn each_sign_in_step_spends_from_the_clients_rate_limit() {
        let stack = stack(Some(2));
        for _ in 0..2 {
            let r = stack.native("/auth/native", "10.0.0.1", "", json!({})).await;
            assert_eq!(r.status(), StatusCode::BAD_REQUEST);
        }
        let r = stack.native("/auth/native", "10.0.0.1", "", json!({})).await;
        assert_eq!(r.status(), StatusCode::TOO_MANY_REQUESTS);
        let r = stack.native("/auth/native", "10.0.0.2", "", json!({})).await;
        assert_eq!(r.status(), StatusCode::BAD_REQUEST, "another client is not limited");
    }

    #[tokio::test]
    async fn rejected_authenticator_code_keeps_the_challenge_until_backoff() {
        let stack = stack(None);
        let client = "10.0.0.1";
        let invitation = "a".repeat(64);
        let password = "a long test password";
        let r = stack.account(None, json!({"action":"invite","name":"ada","code":invitation,"required":true})).await;
        assert_eq!(r.status(), StatusCode::OK);
        let (cookie, nonce) = stack.begin(client).await;
        let r = stack.native("/auth/native", client, &cookie,
            json!({"action":"activate","name":"ada","code":invitation,"password":password,"nonce":nonce})).await;
        let setup = body(r).await;
        assert_eq!(setup["step"], "setup");
        let secret = totp_rs::Secret::Encoded(setup["key"].as_str().unwrap().into()).to_bytes().unwrap();
        let r = stack.native("/auth/native", client, &cookie,
            json!({"action":"confirm","code":"wrong","nonce":nonce})).await;
        assert_eq!(r.status(), StatusCode::BAD_REQUEST);
        assert!(!r.headers().contains_key(header::SET_COOKIE));
        assert_eq!(body(r).await["error"], "invalid_authenticator_code");
        let valid = totp(secret, "ada").unwrap().generate(T0.secs() as u64);
        let r = stack.native("/auth/native", client, &cookie,
            json!({"action":"confirm","code":valid,"nonce":nonce})).await;
        assert_eq!(body(r).await["step"], "manage");

        let (cookie, nonce) = stack.begin(client).await;
        let r = stack.native("/auth/native", client, &cookie,
            json!({"action":"password","name":"ada","password":password,"nonce":nonce})).await;
        assert_eq!(body(r).await["step"], "factor");
        for _ in 0..4 {
            let r = stack.native("/auth/native", client, &cookie,
                json!({"action":"factor","code":valid,"nonce":nonce})).await;
            assert_eq!(body(r).await["error"], "invalid_authenticator_code", "replayed code never signs in");
        }
        let refused = json!({"action":"factor","code":"wrong","nonce":nonce});
        let r = stack.native("/auth/native", client, &cookie, refused.clone()).await;
        assert_eq!(body(r).await["detail"], DENIED);
        let r = stack.native("/auth/native", client, &cookie, refused).await;
        assert_eq!(body(r).await["detail"], EXPIRED);
    }

    #[tokio::test]
    async fn changed_credentials_and_a_block_end_the_accounts_open_sessions() {
        let stack = stack(None);
        let password = "a long test password";
        let sub = active(&mut stack.native.0.lock().unwrap(), "ada", password);
        let other = active(&mut stack.native.0.lock().unwrap(), "bob", password);
        let open = |n: &str, sub: &str| {
            stack.sessions.create(Sid(n.into()), CustodyId(n.into()), sub.to_owned(), T0);
        };
        open("s1", &sub);
        open("s2", &sub);
        open("s3", &other);

        let (cookie, nonce) = stack.begin("10.0.0.1").await;
        let r = stack
            .native("/auth/native", "10.0.0.1", &cookie, json!({"action":"password","name":"ada","password":password,"manage":true,"nonce":nonce}))
            .await;
        assert_eq!(body(r).await["step"], "manage");
        let r = stack
            .native("/auth/native", "10.0.0.1", &cookie, json!({"action":"change","password":"a new long test password","nonce":nonce}))
            .await;
        assert_eq!(body(r).await["step"], "manage");
        assert!(!stack.was_open("s1") && !stack.was_open("s2"), "the password change ended them");

        for change in ["remove_keys", "remove_totp"] {
            let mut db = stack.native.0.lock().unwrap();
            db.advance(Step::Manage("ada".into()), &json!({ "action": change }), 200)
                .unwrap();
            assert_eq!(db.ends, vec![(sub.clone(), KillReason::CredentialsChanged)], "{change}");
            db.ends.clear();
        }

        let r = stack.account(None, json!({"action":"disable","name":"bob"})).await;
        assert_eq!(r.status(), StatusCode::OK);
        assert!(!stack.was_open("s3"), "blocking bob ended his session");
    }

    #[test]
    fn the_last_active_account_cannot_be_blocked_and_a_pending_invitation_can() {
        let mut db = accounts();
        active(&mut db, "ada", "a long test password");
        db.administer(json!({"action":"invite","name":"cy","code":"f".repeat(64)}), "t", 102)
            .unwrap();
        assert_eq!(
            db.administer(json!({"action":"disable","name":"ada"}), "t", 103).err(),
            Some("Another active account must remain enabled.")
        );
        assert!(!db.load("ada").unwrap().unwrap().disabled);
        db.administer(json!({"action":"disable","name":"cy"}), "t", 104)
            .unwrap();
        active(&mut db, "bob", "another long test password");
        db.administer(json!({"action":"disable","name":"ada"}), "t", 105)
            .unwrap();
        assert!(db.administer(json!({"action":"disable","name":"bob"}), "t", 106).is_err());
    }

    #[tokio::test]
    async fn two_delegated_disables_cannot_both_use_one_grant_snapshot() {
        let stack = stack(None);
        {
            let mut db = stack.native.0.lock().unwrap();
            for name in ["ada", "bob", "ordinary"] {
                active(&mut db, name, "another long test password");
            }
        }
        let request = Request::builder().uri("/admin/user-grants?tenant=demo")
            .header("authorization", format!("Bearer {ADMIN_KEY}")).body(Body::empty()).unwrap();
        let response = stack.admin.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let revision = response.headers()[header::ETAG].clone();
        let disable = |actor: &str, target: &str| {
            let request = Request::builder().method("POST").uri("/admin/accounts")
                .header("authorization", format!("Bearer {ADMIN_KEY}"))
                .header("x-admin-actor", actor).header(header::IF_MATCH, revision.clone())
                .body(Body::from(json!({"action":"disable","name":target}).to_string())).unwrap();
            stack.admin.clone().oneshot(request)
        };
        assert_eq!(stack.account(Some("bob"), json!({"action":"disable","name":"ada"})).await.status(),
            StatusCode::PRECONDITION_REQUIRED);
        let (a, b) = tokio::join!(disable("bob", "ada"), disable("ada", "bob"));
        let mut status = [a.unwrap().status(), b.unwrap().status()];
        status.sort();
        assert_eq!(status, [StatusCode::OK, StatusCode::PRECONDITION_FAILED]);
        let db = stack.native.0.lock().unwrap();
        assert_ne!(db.load("ada").unwrap().unwrap().disabled, db.load("bob").unwrap().unwrap().disabled);
    }

    #[tokio::test]
    async fn the_account_audit_names_the_administrator_and_refused_sign_ins_are_session_events() {
        let stack = stack(None);
        let r = stack
            .account(Some("human:session-broker:iss:native%7Cabc"), json!({"action":"invite","name":"ada","code":"a".repeat(64)}))
            .await;
        assert_eq!(r.status(), StatusCode::OK);
        stack
            .account(Some("bad actor"), json!({"action":"invite","name":"bob","code":"b".repeat(64)}))
            .await;
        let actors: Vec<(String, String)> = {
            let db = stack.native.0.lock().unwrap();
            let mut q = db.db.prepare("SELECT action, actor FROM account_audit ORDER BY rowid").unwrap();
            q.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
                .unwrap()
                .map(|r| r.unwrap())
                .collect()
        };
        assert_eq!(
            actors,
            vec![
                ("invited".into(), "human:session-broker:iss:native%7Cabc".into()),
                ("invited".into(), admin::ADMIN_ACTOR.into()),
            ]
        );

        let sub = active(&mut stack.native.0.lock().unwrap(), "cy", "a long test password");
        for name in ["cy", "nobody"] {
            let (cookie, nonce) = stack.begin("10.0.0.1").await;
            let r = stack
                .native("/auth/native", "10.0.0.1", &cookie, json!({"action":"password","name":name,"password":"wrong","nonce":nonce}))
                .await;
            assert_eq!(r.status(), StatusCode::BAD_REQUEST);
        }
        let mut rows = vec![];
        for _ in 0..300 {
            rows = stack.reader.with(|c| {
                crate::store::repo::list_audit(
                    c,
                    &crate::store::repo::AuditQuery {
                        since: None,
                        until: None,
                        action_prefix: Some("session.".into()),
                        subject: None,
                        outcome: None,
                        actor_kind: None,
                        before_seq: None,
                        limit: 10,
                    },
                )
                .unwrap()
            });
            if rows.len() == 2 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let mut seen: Vec<_> = rows.iter().map(|r| (r.row.action.clone(), r.row.subject.clone())).collect();
        seen.sort();
        assert_eq!(
            seen,
            vec![
                ("session.sign_in_refused".to_string(), None),
                ("session.sign_in_refused".to_string(), Some(sub)),
            ]
        );
        let actor: String = stack
            .native
            .0
            .lock()
            .unwrap()
            .db
            .query_row("SELECT actor FROM account_audit WHERE action='refused'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(actor, UNVERIFIED);
    }
    #[test]
    fn mandatory_enrolment_precedes_session_and_a_code_cannot_be_replayed() {
        let mut db = accounts();
        let code = "a".repeat(64);
        let password = "a long test password";
        let listing = db
            .administer(
                json!({"action":"invite","name":"Ada","code":code,"required":true}),
                "t",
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
        assert!(matches!(
            db.advance(Step::Factor(name), &factor, 151),
            Ok(Reply::RetryCode(_))
        ));
        // Another active account remains, so this one can be blocked.
        active(&mut db, "zed", "another long test password");
        db.administer(json!({"action":"disable","name":"ada"}), "t", 152)
            .unwrap();
        assert!(db.advance(Step::Start, &login, 153).is_err());
    }
    #[test]
    fn five_wrong_passwords_lock_the_account_for_a_while_and_a_right_one_resets_the_count() {
        let mut db = accounts();
        let (code, password) = ("b".repeat(64), "another long test password");
        db.administer(json!({"action":"invite","name":"bob","code":code,"required":false}), "t", 100)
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
        db.administer(json!({"action":"enable","name":"bob"}), "t", at - 1).unwrap();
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
            db.administer(json!({"action":"invite","name":"cy","code":code.repeat(64),"required":required}), "t", 100)
                .unwrap();
        }
        assert!(db.load("cy").unwrap().unwrap().required);
    }

    /// Gives `name` an authenticator; returns its secret.
    fn with_totp(db: &mut Accounts, name: &str) -> Vec<u8> {
        let secret = vec![9; 20];
        let mut a = db.load(name).unwrap().unwrap();
        a.totp = crypto::seal(&secret, a.id.as_bytes());
        db.save(&a, "authenticator_added", "t", 102).unwrap();
        secret
    }
    fn audit(db: &Accounts) -> Vec<(String, String)> {
        let mut q = db
            .db
            .prepare("SELECT action, actor FROM account_audit ORDER BY rowid")
            .unwrap();
        q.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .map(|r| r.unwrap())
            .collect()
    }
    const OLD: &str = "a long test password";
    const NEW: &str = "a new long test password";
    fn offer(name: &str, code: &str) -> Value {
        json!({"action":"reset","name":name,"code":code})
    }
    fn reset(name: &str, code: &str, password: &str) -> Value {
        json!({"action":"reset","name":name,"code":code,"password":password})
    }
    fn login(name: &str, password: &str) -> Value {
        json!({"action":"password","name":name,"password":password})
    }

    #[test]
    fn a_reset_changes_the_password_only_after_the_authenticator_code_and_works_once() {
        let mut db = accounts();
        let sub = active(&mut db, "ada", OLD);
        let secret = with_totp(&mut db, "ada");
        let code = "1".repeat(64);
        let generator = totp(secret, "ada").unwrap();
        let listing = db
            .administer(offer("Ada", &code), "platform:acme:native|boss", 200)
            .unwrap();
        assert!(!listing.to_string().contains(&code));
        assert_eq!(listing["accounts"][0]["reset"], true);
        let stored = db.load("ada").unwrap().unwrap();
        assert!(
            verify(&stored.password, OLD),
            "offering a reset leaves the password"
        );
        assert_eq!(stored.reset_expires, 800);
        assert!(
            matches!(
                db.advance(Step::Start, &login("ada", OLD), 201),
                Ok(Reply::Next(Step::Factor(_), _))
            ),
            "the password still works while a reset is pending"
        );

        assert_eq!(
            db.advance(Step::Start, &reset("ada", &"2".repeat(64), NEW), 210)
                .err(),
            Some(DENIED)
        );
        assert!(db
            .advance(Step::Start, &reset("ada", &code, "short"), 211)
            .is_err());
        let Reply::Next(Step::Reset(name, pending), answer) = db
            .advance(Step::Start, &reset("ada", &code, NEW), 212)
            .unwrap()
        else {
            panic!("no password change before the authenticator code")
        };
        assert_eq!(answer, json!({"step":"factor"}));
        assert!(verify(&db.load("ada").unwrap().unwrap().password, OLD));

        let Reply::RetryCode(Step::Reset(name, pending)) = db
            .advance(
                Step::Reset(name, pending),
                &json!({"action":"factor","code":"000000"}),
                213,
            )
            .unwrap()
        else {
            panic!("a wrong code can be corrected")
        };
        let after_wrong = db.load("ada").unwrap().unwrap();
        assert!(
            verify(&after_wrong.password, OLD),
            "a wrong code leaves the old password"
        );
        assert!(
            after_wrong.resettable(&pending.offer, 214),
            "and the reset pending"
        );
        assert!(db.ends.is_empty());

        // Another open ceremony for the account, and one for somebody else.
        for (id, who) in [("x", "ada"), ("y", "bob")] {
            db.attempts.insert(
                id.into(),
                Attempt {
                    source: String::new(),
                    until: 900,
                    destination: None,
                    nonce: String::new(),
                    step: Step::Factor(who.into()),
                },
            );
        }
        let right = json!({"action":"factor","code":generator.generate(240)});
        let Reply::Signed(signed) = db.advance(Step::Reset(name, pending), &right, 240).unwrap()
        else {
            panic!("an accepted code signs in")
        };
        assert_eq!(signed, sub);
        assert_eq!(db.ends, vec![(sub.clone(), KillReason::CredentialsChanged)]);
        assert!(!db.attempts.contains_key("x") && db.attempts.contains_key("y"));
        let done = db.load("ada").unwrap().unwrap();
        assert!(verify(&done.password, NEW) && !verify(&done.password, OLD));
        assert!(
            done.reset.is_empty()
                && done.reset_expires == 0
                && done.failures == 0
                && done.retry == 0
        );
        assert!(!done.totp.is_empty(), "the authenticator stays");
        assert_eq!(
            db.administer(Value::Null, "t", 241).unwrap()["accounts"][0]["reset"],
            false
        );

        assert_eq!(
            db.advance(Step::Start, &login("ada", OLD), 250).err(),
            Some(DENIED)
        );
        assert!(matches!(
            db.advance(Step::Start, &login("ada", NEW), 251),
            Ok(Reply::Next(Step::Factor(_), _))
        ));
        assert_eq!(
            db.advance(
                Step::Start,
                &reset("ada", &code, "yet another long password"),
                252
            )
            .err(),
            Some(DENIED),
            "the value works once"
        );
        let rows = audit(&db);
        assert!(rows.contains(&("reset_offered".into(), "platform:acme:native|boss".into())));
        assert!(rows.contains(&("password_reset".into(), sub)));
        assert_eq!(rows.iter().filter(|r| r.0 == "refused").count(), 3);
        assert!(rows
            .iter()
            .filter(|r| r.0 == "refused")
            .all(|r| r.1 == UNVERIFIED));
    }

    #[test]
    fn a_reset_expires_and_a_second_offer_replaces_the_first() {
        let mut db = accounts();
        active(&mut db, "ada", OLD);
        let secret = with_totp(&mut db, "ada");
        let generator = totp(secret, "ada").unwrap();
        let (first, second) = ("1".repeat(64), "2".repeat(64));
        db.administer(offer("ada", &first), "t", 200).unwrap();
        assert_eq!(
            db.advance(Step::Start, &reset("ada", &first, NEW), 800)
                .err(),
            Some(DENIED),
            "expired"
        );
        let Reply::Next(step, _) = db
            .advance(Step::Start, &reset("ada", &first, NEW), 799)
            .unwrap()
        else {
            panic!("still in time")
        };
        let late = json!({"action":"factor","code":generator.generate(801)});
        assert_eq!(
            db.advance(step, &late, 801).err(),
            Some(DENIED),
            "expired between the two steps"
        );
        assert!(verify(&db.load("ada").unwrap().unwrap().password, OLD));

        db.administer(offer("ada", &first), "t", 1000).unwrap();
        let Reply::Next(held, _) = db
            .advance(Step::Start, &reset("ada", &first, NEW), 1001)
            .unwrap()
        else {
            panic!("offered again")
        };
        db.administer(offer("ada", &second), "t", 1002).unwrap();
        assert_eq!(
            db.advance(Step::Start, &reset("ada", &first, NEW), 1003)
                .err(),
            Some(DENIED),
            "replaced"
        );
        let code = json!({"action":"factor","code":generator.generate(1020)});
        assert_eq!(
            db.advance(held, &code, 1020).err(),
            Some(DENIED),
            "a ceremony on the replaced value"
        );
        assert!(verify(&db.load("ada").unwrap().unwrap().password, OLD));
        assert!(matches!(
            db.advance(Step::Start, &reset("ada", &second, NEW), 1021),
            Ok(Reply::Next(Step::Reset(..), _))
        ));
    }

    #[test]
    fn a_reset_is_refused_for_blocked_pending_unknown_and_single_factor_accounts() {
        let mut db = accounts();
        let code = "1".repeat(64);
        active(&mut db, "ada", OLD);
        assert_eq!(
            db.administer(offer("ada", &code), "t", 200).err(),
            Some(NO_FACTOR)
        );
        assert!(db.load("ada").unwrap().unwrap().reset.is_empty());
        assert_eq!(
            db.administer(offer("nobody", &code), "t", 200).err(),
            Some("Unknown account.")
        );
        assert_eq!(
            db.administer(offer("ada", "short"), "t", 200).err(),
            Some("Invalid reset.")
        );
        db.administer(
            json!({"action":"invite","name":"cy","code":"c".repeat(64)}),
            "t",
            200,
        )
        .unwrap();
        assert_eq!(
            db.administer(offer("cy", &code), "t", 201).err(),
            Some("That account is not active.")
        );
        assert_eq!(
            db.advance(Step::Start, &reset("cy", &code, NEW), 202).err(),
            Some(DENIED)
        );
        assert!(
            db.load("cy").unwrap().unwrap().password.is_empty(),
            "a reset never activates"
        );

        active(&mut db, "bob", OLD);
        with_totp(&mut db, "bob");
        db.administer(offer("bob", &code), "t", 210).unwrap();
        db.administer(json!({"action":"disable","name":"bob"}), "t", 211)
            .unwrap();
        assert_eq!(
            db.advance(Step::Start, &reset("bob", &code, NEW), 212)
                .err(),
            Some(DENIED),
            "blocked after the offer"
        );
        assert_eq!(
            db.administer(offer("bob", &code), "t", 213).err(),
            Some("That account is not active.")
        );

        // The authenticator went after the offer: the value alone is never enough.
        active(&mut db, "dee", OLD);
        with_totp(&mut db, "dee");
        db.administer(offer("dee", &code), "t", 220).unwrap();
        db.advance(
            Step::Manage("dee".into()),
            &json!({"action":"remove_totp"}),
            221,
        )
        .unwrap();
        assert_eq!(
            db.advance(Step::Start, &reset("dee", &code, NEW), 222)
                .err(),
            Some(NO_FACTOR)
        );
        assert!(verify(&db.load("dee").unwrap().unwrap().password, OLD));
        assert!(!audit(&db).iter().any(|r| r.0 == "password_reset"));
    }

    #[test]
    fn wrong_reset_values_wait_like_wrong_passwords_and_an_older_row_still_loads() {
        let mut db = accounts();
        active(&mut db, "ada", OLD);
        with_totp(&mut db, "ada");
        let code = "1".repeat(64);
        db.administer(offer("ada", &code), "t", 200).unwrap();
        for at in 210..215 {
            assert!(db
                .advance(Step::Start, &reset("ada", &"2".repeat(64), NEW), at)
                .is_err());
        }
        assert_eq!(
            db.advance(Step::Start, &reset("ada", &code, NEW), 215)
                .err(),
            Some(DENIED),
            "waiting"
        );
        assert!(matches!(
            db.advance(Step::Start, &reset("ada", &code, NEW), 245),
            Ok(Reply::Next(..))
        ));
        assert!(guessable(&Step::Start, "reset"));

        db.db.execute(
            "UPDATE accounts SET data=json_remove(data,'$.reset','$.reset_expires') WHERE name='ada'",
            [],
        ).unwrap();
        let old_row = db.load("ada").unwrap().unwrap();
        assert!(old_row.reset.is_empty() && old_row.reset_expires == 0);
    }

    #[tokio::test]
    async fn a_reset_over_the_routes_records_the_actor_ends_sessions_and_signs_in() {
        let stack = stack(None);
        let client = "10.0.0.1";
        let (sub, secret) = {
            let mut db = stack.native.0.lock().unwrap();
            let sub = active(&mut db, "ada", OLD);
            (sub, with_totp(&mut db, "ada"))
        };
        stack
            .sessions
            .create(Sid("s1".into()), CustodyId("s1".into()), sub.clone(), T0);
        let code = "3".repeat(64);
        let r = stack
            .account(Some("platform:acme:native%7Cboss"), offer("ada", &code))
            .await;
        assert_eq!(r.status(), StatusCode::OK);
        let listing = body(r).await;
        assert_eq!(listing["accounts"][0]["reset"], true);
        assert!(!listing.to_string().contains(&code));

        let (cookie, nonce) = stack.begin(client).await;
        let r = stack
            .native(
                "/auth/native",
                client,
                &cookie,
                json!({"action":"reset","name":"ada","code":code,"password":NEW,"nonce":nonce}),
            )
            .await;
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(body(r).await, json!({"step":"factor"}));
        let r = stack
            .native(
                "/auth/native",
                client,
                &cookie,
                json!({"action":"factor","code":"000000","nonce":nonce}),
            )
            .await;
        assert_eq!(r.status(), StatusCode::BAD_REQUEST);
        assert_eq!(body(r).await["error"], "invalid_authenticator_code");
        let valid = totp(secret, "ada").unwrap().generate(T0.secs() as u64);
        let r = stack
            .native(
                "/auth/native",
                client,
                &cookie,
                json!({"action":"factor","code":valid,"nonce":nonce}),
            )
            .await;
        assert_eq!(r.status(), StatusCode::OK);
        assert!(
            r.headers().get_all(header::SET_COOKIE).iter().count() > 1,
            "session cookies are set"
        );
        assert_eq!(body(r).await, json!({"step":"done"}));
        assert!(
            !stack.was_open("s1"),
            "the reset ended the session opened with the old password"
        );

        let db = stack.native.0.lock().unwrap();
        assert!(verify(&db.load("ada").unwrap().unwrap().password, NEW));
        let rows = audit(&db);
        assert!(rows.contains(&("reset_offered".into(), "platform:acme:native%7Cboss".into())));
        assert_eq!(rows.last().unwrap(), &("password_reset".to_string(), sub));
    }
}
