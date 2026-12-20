//! `GET /auth/login` and `GET /auth/callback` — the OAuth2/OIDC
//! authorization-code entry path (M2, §4 of the implementation strategy).
//!
//! ## Wiring: why an `Extension`, not `State`
//!
//! `http::router(state)`'s signature is fixed — dozens of existing tests
//! call it with nothing but an `AppState`, and `AppState` itself carries no
//! OIDC client (nor may it gain one for this milestone). Rather than
//! changing either, the handlers below take their `Arc<ProviderRegistry>` as
//! an axum request [`Extension`] instead of a second `State`: extensions are
//! populated by a `tower::Layer`, which can be applied to the already-built
//! router from *outside* `http::router`, so none of the existing state
//! plumbing has to move. Whoever assembles the full app — production
//! wiring, or this module's own tests — does:
//!
//! ```ignore
//! let app = session_broker::http::router(state)
//!     .layer(axum::extract::Extension(Arc::new(provider_registry)));
//! ```
//!
//! Every other route ignores the extension; only these two extract it, so
//! routes that never see `/auth/*` traffic behave identically whether or not
//! the layer is present.

use std::sync::Arc;

use axum::extract::{Extension, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::{Deserialize, Serialize};

use super::error::{ApiError, ErrorCode};
use super::{desktop, guards};
use super::{AppState, HttpConfig};
use crate::clock::Timestamp;
use crate::oauth::{random_id, OauthError, UpstreamTokens, DEFAULT_PROVIDER, TXN_TTL_SECS};
use crate::providers::{LoginRefusal, ProviderRegistry};
use crate::session::{CustodyId, Sid};

#[derive(Debug, Default, Deserialize)]
pub struct LoginQuery {
    return_to: Option<String>,
    /// Which provider. Optional while exactly one is enabled.
    provider: Option<String>,
}

#[derive(Debug, Serialize)]
struct ProviderChoice {
    id: String,
    display_name: String,
}

#[derive(Debug, Serialize)]
struct ProviderChoices {
    providers: Vec<ProviderChoice>,
}

/// `GET /auth/providers` — the enabled providers, for a sign-in chooser. Public
/// on purpose: a login page has to render before anyone has signed in, and an id
/// and a display name are what that page would show anyway.
pub async fn providers(
    native: Option<Extension<super::native::Native>>,
    Extension(registry): Extension<Arc<ProviderRegistry>>,
) -> Response {
    let mut providers: Vec<_> = registry
        .enabled()
        .into_iter()
        .map(|(id, display_name)| ProviderChoice { id, display_name })
        .collect();
    if native.is_some_and(|n| n.enabled()) {
        providers.insert(0, ProviderChoice { id: "native".into(), display_name: "Quant Workbench".into() });
    }
    (
        [(header::CACHE_CONTROL, "no-store")],
        Json(ProviderChoices { providers }),
    )
        .into_response()
}

fn refusal_words(refusal: LoginRefusal) -> (ErrorCode, String) {
    match refusal {
        LoginRefusal::NoProviders => (
            ErrorCode::NoProviders,
            "No identity provider is enabled on this broker.".to_owned(),
        ),
        LoginRefusal::Required => (
            ErrorCode::ProviderRequired,
            "Several identity providers are enabled: choose one from /auth/providers and pass it as ?provider=.".to_owned(),
        ),
        LoginRefusal::Unknown => (
            ErrorCode::UnknownProvider,
            "No identity provider has that id.".to_owned(),
        ),
        LoginRefusal::Disabled => (
            ErrorCode::ProviderDisabled,
            "That identity provider is disabled.".to_owned(),
        ),
        LoginRefusal::Unavailable(failure) => {
            tracing::warn!(error = %failure, "login refused: provider discovery failed");
            (
                ErrorCode::ProviderUnavailable,
                format!("The identity provider could not be reached ({}).", failure.failure),
            )
        }
    }
}

/// `GET /auth/login?return_to=/path` — validates `return_to` (INV-4, via the
/// existing `guards::safe_return_to`), starts a login transaction (INV-3),
/// cookies its opaque id, and sends the browser to the IdP.
pub async fn login(
    State(state): State<AppState>,
    crate::http::guards::PeerAddr(peer): crate::http::guards::PeerAddr,
    Extension(registry): Extension<Arc<ProviderRegistry>>,
    Query(query): Query<LoginQuery>,
    headers: HeaderMap,
) -> Response {
    // Absent is fine (no redirect target requested); present-but-unsafe is
    // rejected outright rather than silently downgraded, per the documented
    // `/auth/login` contract (`400 bad_request`) — unlike the interactive
    // refresh navigation, which falls back to `/` instead, this endpoint
    // hasn't started a transaction yet, so there is nothing to protect by
    // continuing.
    let return_to = match query.return_to.as_deref() {
        None => None,
        Some(raw) => match guards::safe_return_to(Some(raw)) {
            Some(safe) => Some(safe),
            None => {
                return ApiError::new(
                    ErrorCode::BadRequest,
                    "return_to must be a same-origin absolute path",
                )
                .into_response()
            }
        },
    };

    // Checked AFTER `return_to` validation so a malformed request is refused on
    // its merits rather than spending someone's budget, and BEFORE the txn is
    // minted, which is the resource this protects.
    if let Some(limit) = &state.rate_limit {
        if let Some(response) = limit.check(peer.as_ref(), &headers, "login") {
            return response;
        }
    }

    let oidc = match registry.client_for_login(query.provider.as_deref()).await {
        Ok(oidc) => oidc,
        Err(refusal) => {
            let (code, detail) = refusal_words(refusal);
            // A desktop sign-in is waiting in the app, which should hear this too.
            if let Some(attempt) = desktop::attempt_of(return_to.as_deref()) {
                let name = serde_json::to_value(code).ok().and_then(|v| v.as_str().map(str::to_owned));
                desktop::note_failure(attempt, name.as_deref().unwrap_or("error"), &detail, state.clock.now().secs());
            }
            return ApiError::new(code, detail).into_response();
        }
    };

    let now = state.clock.now();
    let (authorize_url, txn) = oidc.begin_login(return_to, now);

    let mut response = redirect(&authorize_url);
    append_cookie(
        &mut response,
        txn_cookie(&state.config, txn.cookie_value(), TXN_TTL_SECS as i64),
    );
    response
}

#[derive(Debug, Default, Deserialize)]
pub struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
    error_description: Option<String>,
    /// RFC 9207. Not every provider sends it; when one does it must match.
    iss: Option<String>,
}

/// `GET /auth/callback?code=&state=` (and the `?error=` form). Any failure —
/// missing txn cookie, `state` mismatch, expired txn, failed exchange, bad
/// `id_token` — deletes the txn, creates no session, and lands on the
/// configured error page with `?error=oauth_error`. Success creates the
/// session via the existing `SessionMap::create`, issues its cookies via the
/// existing `HttpConfig::issue_cookies`, and redirects to the txn's stored
/// `return_to`.
pub async fn callback(
    State(state): State<AppState>,
    Extension(registry): Extension<Arc<ProviderRegistry>>,
    Query(query): Query<CallbackQuery>,
    headers: HeaderMap,
) -> Response {
    let now = state.clock.now();
    let txn_id = guards::cookie(&headers, txn_cookie_name(&state.config)).map(str::to_owned);

    let mut response = match txn_id.as_deref() {
        // INV-3a: no txn cookie at all. Nothing was ever created for this
        // request, so there is nothing to discard — straight to the error
        // page, no session.
        None => {
            record_login_failure(&state, "no_txn_cookie", now);
            error_redirect(&state.config, "no_txn_cookie", "The browser sent no sign-in cookie with this response.")
        }
        Some(id) => {
            // Read before `resolve` consumes the txn: a failed desktop sign-in has an app waiting for the answer.
            let txn_return_to = registry.txn_return_to(id);
            match resolve(&registry, id, &query, now).await {
                Ok((tokens, return_to)) => success_response(&state, tokens, return_to, now),
                Err(error) => {
                    tracing::warn!(%error, "oauth callback failed");
                    record_login_failure(&state, error.code(), now);
                    if let Some(attempt) = desktop::attempt_of(txn_return_to.as_deref()) {
                        desktop::note_failure(attempt, error.code(), &error.to_string(), now.secs());
                    }
                    error_redirect(&state.config, error.code(), &error.to_string())
                }
            }
        }
    };

    // The txn cookie's job ends here regardless of outcome: expire it so a
    // retried navigation to this URL is unambiguously a fresh, cookie-less
    // attempt rather than a reuse of this one.
    append_cookie(&mut response, expire_txn_cookie(&state.config));
    response
}

/// The one "touch" of the presented txn (INV-3: deletion happens on first
/// touch, success or failure alike) — every early-return path here still
/// consumes the txn before giving up.
async fn resolve(
    registry: &ProviderRegistry,
    txn_id: &str,
    query: &CallbackQuery,
    now: Timestamp,
) -> Result<(UpstreamTokens, Option<String>), OauthError> {
    // The server's own record says which provider this login belongs to. Nothing
    // the browser sends can steer the exchange at another one.
    let provider_id = registry
        .txn_provider(txn_id)
        .ok_or(OauthError::UnknownTxn)?;
    let oidc = match registry.client_for_callback(&provider_id).await {
        Ok(oidc) => oidc,
        Err(error) => {
            registry.discard_txn(txn_id);
            return Err(error);
        }
    };
    if query.iss.as_deref().is_some_and(|iss| iss != oidc.issuer()) {
        oidc.discard_txn(txn_id);
        return Err(OauthError::IssuerMismatch);
    }
    if let Some(error) = &query.error {
        oidc.discard_txn(txn_id);
        let said = match &query.error_description {
            Some(description) => format!("{error}: {description}"),
            None => error.clone(),
        };
        return Err(OauthError::ProviderError(said));
    }
    let (Some(code), Some(state_param)) = (query.code.as_deref(), query.state.as_deref()) else {
        oidc.discard_txn(txn_id);
        return Err(OauthError::ProviderError(
            "callback is missing code or state".to_owned(),
        ));
    };
    let (tokens, return_to) = oidc.complete_login(txn_id, state_param, code, now).await?;
    // The config provider keeps the upstream spelling, so an upstream sub of
    // `entra|123` there would BE provider `entra`'s person 123.
    if tokens.provider_id == DEFAULT_PROVIDER && registry.subject_collides(&tokens.sub) {
        return Err(OauthError::SubjectCollision);
    }
    Ok((tokens, return_to))
}

pub(super) fn success_response(
    state: &AppState,
    tokens: UpstreamTokens,
    return_to: Option<String>,
    now: Timestamp,
) -> Response {
    if tokens.sub.starts_with("native|") && tokens.provider_id!="native" {
        return error_redirect(&state.config,"invalid_subject","That subject namespace is reserved.");
    }
    let sid = Sid(random_id());
    let custody = CustodyId(random_id());

    // Custody FIRST, write-through, and a failure here fails the login.
    //
    // Two reasons the order is not negotiable. `session.custody_id` is a
    // foreign key onto `custody`, so a session written first would fail its
    // own batch. And a session created without a durable grant behind it is a
    // session whose every upstream call will fail for its entire life — the
    // user would appear logged in and be unable to do anything, which is worse
    // than being told the login failed and retrying.
    if let Some(sink) = &state.custody {
        let grant = crate::custody::NewGrant {
            sub: tokens.sub.clone(),
            // An IdP that returned no refresh token means custody cannot be
            // renewed; the access token still works until it expires, and the
            // keepalive worker will mark the custody dead when it cannot
            // refresh. Recording it empty is honest about that.
            refresh_token: tokens.refresh_token.clone().unwrap_or_default(),
            access_token: tokens.access_token.clone(),
            access_exp: tokens.expires_at,
            scope: tokens.scope.clone(),
            provider_id: tokens.provider_id.clone(),
        };
        if let Err(e) = sink.take_custody(&custody, &grant, now) {
            tracing::error!(error = %e, "could not take custody of the upstream grant; refusing the login");
            if let Some(attempt) = desktop::attempt_of(return_to.as_deref()) {
                desktop::note_failure(attempt, "custody_failed", "The broker could not store the sign-in in its own database.", now.secs());
            }
            return error_redirect(
                &state.config,
                "custody_failed",
                "The broker could not store the sign-in in its own database. Nothing is wrong at the provider; check the broker log.",
            );
        }
    }

    let issued = state
        .sessions
        .create(sid.clone(), custody.clone(), tokens.sub.clone(), now);
    if let Some(attempt) = desktop::attempt_of(return_to.as_deref()) {
        desktop::note_login(attempt, &sid.0, now.secs());
    }

    if let Some(sink) = &state.audit {
        sink.record(
            crate::audit::Event::new(
                crate::audit::action::SESSION_CREATED,
                crate::audit::Outcome::Success,
                crate::audit::ActorKind::User,
                now,
            )
            .subject(tokens.sub.clone())
            .sid(sid.0.clone())
            .custody_id(custody.0.clone())
            .detail(serde_json::json!({ "provider": tokens.provider_id })),
        );
    }

    // INV-4, belt and suspenders: re-validate before trusting a value that,
    // structurally, can only ever have come from a prior, already-validated
    // `/auth/login` call — the IdP itself never sees or influences it.
    let destination =
        guards::safe_return_to(return_to.as_deref()).unwrap_or_else(|| "/".to_owned());

    let mut response = redirect(&destination);
    for cookie in state.config.issue_cookies(&issued) {
        append_cookie(&mut response, cookie);
    }
    response
}

/// Record a failed login (ADR-0015, Tier B).
///
/// Audited even though no subject is known — that is the point. A run of
/// `state_mismatch` or `unknown_txn` with no successful login between them is
/// what a replay or a CSRF-on-login attempt looks like from the server, and it
/// is invisible if only successes are recorded.
///
/// The `reason` is [`OauthError::code`], not its `Display`: the latter carries
/// provider-supplied strings, which are attacker-influenced and would make the
/// column impossible to group by.
fn record_login_failure(state: &AppState, reason: &'static str, now: crate::clock::Timestamp) {
    let Some(sink) = &state.audit else { return };
    sink.record(
        crate::audit::Event::new(
            crate::audit::action::LOGIN_FAILED,
            crate::audit::Outcome::Failure,
            crate::audit::ActorKind::Anonymous,
            now,
        )
        .reason(reason),
    );
}

/// `/auth/*`'s failure destination. `HttpConfig` carries no configurable
/// error page today (only a hardcoded `login_path`, built the same way) and
/// must not gain one for this milestone (see this module's wiring note and
/// `http/mod.rs`'s docs), so `/error` — the same default
/// `BrokerConfig::error_page_path` already uses — is hardcoded here too.
fn error_redirect(config: &HttpConfig, code: &str, detail: &str) -> Response {
    let reference = random_id();
    let mut held = failures().lock().unwrap_or_else(|e| e.into_inner());
    if held.len() >= FAILURES_HELD {
        held.pop_front();
    }
    held.push_back(Failure {
        reference: reference.clone(),
        code: code.to_owned(),
        detail: detail.chars().take(800).collect(),
    });
    drop(held);
    redirect(&format!("{}/error?error=oauth_error&ref={reference}", config.origin()))
}

/// What a failed sign-in said, for the page it lands on. The page reads it by an
/// unguessable reference and never from the query, so a crafted link cannot put
/// words on this origin.
struct Failure {
    reference: String,
    code: String,
    detail: String,
}

const FAILURES_HELD: usize = 64;

fn failures() -> &'static std::sync::Mutex<std::collections::VecDeque<Failure>> {
    static HELD: std::sync::OnceLock<std::sync::Mutex<std::collections::VecDeque<Failure>>> =
        std::sync::OnceLock::new();
    HELD.get_or_init(Default::default)
}

/// What to do about a failure, by the provider's own code where it has a known fix.
pub(super) fn failure_hint(code: &str, detail: &str) -> &'static str {
    const BY_DETAIL: &[(&str, &str)] = &[
        ("AADSTS7000215", "Entra rejected the client secret. Save the secret's Value, not its Secret ID, in Admin > Authentication."),
        ("AADSTS7000222", "The client secret has expired. Create a new one in Entra and save its Value in Admin > Authentication."),
        ("AADSTS700025", "Entra treats this app as a public client. Register the redirect URI under the Web platform, remove it from Mobile and desktop or Single-page application, and set Allow public client flows to No."),
        ("AADSTS50011", "The redirect URI is not registered on the app. Copy it from Admin > Authentication into the provider exactly."),
        ("AADSTS65001", "The app needs consent. Ask a tenant administrator to grant it."),
        ("AADSTS700016", "The client ID was not found in this tenant. Check the client ID and tenant ID."),
        ("access_denied", "Access was declined at the provider. Sign in again and accept, or ask an administrator for access."),
        ("invalid_client", "The provider rejected the client credentials. Check the client ID and secret in Admin > Authentication."),
        ("redirect_uri", "The redirect URI does not match. Copy it from Admin > Authentication into the provider exactly."),
    ];
    if let Some((_, hint)) = BY_DETAIL.iter().find(|(needle, _)| detail.contains(needle)) {
        return hint;
    }
    match code {
        "no_txn_cookie" | "unknown_txn" => "This sign-in attempt was not found. Start again from the sign-in link, in one browser and on one host name (localhost and 127.0.0.1 hold separate cookies).",
        "not_granted" => "This person signed in but holds no grant here. An administrator can grant a role in Admin > Authentication.",
        "txn_expired" => "This sign-in attempt took too long. Start again.",
        "state_mismatch" | "iss_mismatch" => "This response does not belong to the sign-in that was started. Start again; if it repeats, tell an administrator.",
        "invalid_id_token" => "The provider's identity token failed verification. Check the issuer and client ID, and the machine's clock.",
        "provider_disabled" | "provider_gone" => "This provider is no longer available. Ask an administrator.",
        _ => "Start again; if it repeats, give an administrator this message.",
    }
}

pub(super) fn escape_html(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&#39;")
}

#[derive(Debug, Deserialize)]
pub struct ErrorPageQuery {
    #[serde(rename = "ref")]
    reference: Option<String>,
}

/// `GET /error?ref=`: where a failed sign-in lands. A browser gets a page and a caller
/// asking for `application/json` gets `{error, detail, hint}`; both are status 400.
pub async fn error_page(Query(query): Query<ErrorPageQuery>, headers: HeaderMap) -> Response {
    let found = query.reference.as_deref().and_then(|reference| {
        let held = failures().lock().unwrap_or_else(|e| e.into_inner());
        held.iter().find(|f| f.reference == reference).map(|f| (f.code.clone(), f.detail.clone()))
    });
    let (code, detail) = found.unwrap_or_else(|| {
        ("unknown_failure".to_owned(), "No details are held for this sign-in: the link is old, or the broker has restarted.".to_owned())
    });
    let hint = failure_hint(&code, &detail);
    let wants_json = headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|accept| accept.contains("application/json"));
    if wants_json {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": code, "detail": detail, "hint": hint }))).into_response();
    }
    let body = format!(
        "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><title>Sign-in failed</title>\
         <body style=\"font:15px system-ui;max-width:42rem;margin:4rem auto;padding:0 1rem\">\
         <h1 style=\"font-size:1.4rem\">Sign-in failed</h1><p>{}</p>\
         <p style=\"opacity:.75\">The provider said:</p>\
         <pre style=\"white-space:pre-wrap;word-break:break-word\">{}</pre>\
         <p style=\"opacity:.75\">Code: <code>{}</code></p></body></html>",
        escape_html(hint),
        escape_html(&detail),
        escape_html(&code),
    );
    (StatusCode::BAD_REQUEST, [(header::CONTENT_TYPE, "text/html; charset=utf-8")], body).into_response()
}

fn redirect(location: &str) -> Response {
    let mut response = StatusCode::SEE_OTHER.into_response();
    response.headers_mut().insert(
        header::LOCATION,
        location.parse().unwrap_or(HeaderValue::from_static("/")),
    );
    response
}

pub(super) fn append_cookie(response: &mut Response, cookie: String) {
    if let Ok(value) = cookie.parse() {
        response.headers_mut().append(header::SET_COOKIE, value);
    }
}

/// `__Host-broker_txn` in hardened mode, `broker_txn` over loopback —
/// mirrors exactly the derivation `HttpConfig::session_cookie_name` makes.
/// `HttpConfig` exposes no `secure` accessor for this module to read
/// directly, so this infers the same boolean from the one public signal
/// that already carries it: whether the session cookie name carries the
/// `__Host-` prefix. Getting this wrong would silently break dev (loopback,
/// non-HTTPS) logins, since `Secure` cookies are dropped there.
pub(super) fn txn_cookie_name(config: &HttpConfig) -> &'static str {
    if config.session_cookie_name().starts_with("__Host-") {
        "__Host-broker_txn"
    } else {
        "broker_txn"
    }
}

/// Built to match `HttpConfig`'s own attribute ordering
/// (`Path=/; SameSite=Lax; Max-Age=...[; Secure]; HttpOnly`), so the txn
/// cookie is indistinguishable in shape from the session/meta cookies it
/// sits alongside — see `http/mod.rs`'s `HttpConfig::attributes`.
pub(super) fn txn_cookie(config: &HttpConfig, value: &str, max_age: i64) -> String {
    let name = txn_cookie_name(config);
    let mut attrs = format!("; Path=/; SameSite=Lax; Max-Age={max_age}");
    if name.starts_with("__Host-") {
        attrs.push_str("; Secure");
    }
    attrs.push_str("; HttpOnly");
    format!("{name}={value}{attrs}")
}

fn expire_txn_cookie(config: &HttpConfig) -> String {
    txn_cookie(config, "", 0)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::body::Body;
    use axum::http::{header, Request, StatusCode};
    use axum::response::Response;
    use axum::Router;
    use mock_idp::{spawn_mock_idp, MockIdpConfig, MockIdpHandle};
    use tower::ServiceExt as _;

    use super::*;
    use crate::clock::TestClock;
    use crate::oauth::OidcClient;
    use crate::session::{SessionMap, SessionPolicy};

    const T0: Timestamp = Timestamp(1_700_000_000);
    const ORIGIN: &str = "https://app.example.com";
    const CLIENT_ID: &str = "session-broker-dev";
    const CLIENT_SECRET: &str = "dev-secret";
    const REDIRECT_URI: &str = "http://localhost:8080/auth/callback";

    struct Harness {
        router: Router,
        sessions: Arc<SessionMap>,
        idp: MockIdpHandle,
    }

    impl Harness {
        async fn new() -> Harness {
            let idp = spawn_mock_idp(MockIdpConfig::default()).await.unwrap();
            let oidc = OidcClient::discover_for_tests(
                idp.base_url(),
                CLIENT_ID,
                CLIENT_SECRET,
                REDIRECT_URI,
                &["openid", "offline_access"],
            )
            .await
            .expect("discovery against the spawned mock IdP must succeed");

            let clock = TestClock::new(T0);
            let sessions = Arc::new(SessionMap::new(SessionPolicy::default()));
            let config = Arc::new(HttpConfig::new(ORIGIN, &SessionPolicy::default()).unwrap());
            let state = AppState {
                sessions: sessions.clone(),
                clock: Arc::new(clock),
                config,
                custody: None,
                audit: None,
                metrics: crate::telemetry::Metrics::new(),
                rate_limit: None,
                issuer: None,
            };
            let router = crate::http::router(state).layer(Extension(Arc::new(
                ProviderRegistry::with_default_client(oidc, REDIRECT_URI),
            )));

            Harness {
                router,
                sessions,
                idp,
            }
        }

        async fn send(&self, request: Request<Body>) -> Response {
            self.router.clone().oneshot(request).await.unwrap()
        }

        async fn shutdown(self) {
            self.idp.shutdown().await;
        }
    }

    fn get(uri: String) -> Request<Body> {
        Request::builder()
            .method("GET")
            .uri(uri)
            .body(Body::empty())
            .unwrap()
    }

    fn get_with_cookie(uri: String, cookie: &str) -> Request<Body> {
        Request::builder()
            .method("GET")
            .uri(uri)
            .header("cookie", cookie.to_owned())
            .body(Body::empty())
            .unwrap()
    }

    fn location(response: &Response) -> String {
        response
            .headers()
            .get(header::LOCATION)
            .expect("a Location header")
            .to_str()
            .unwrap()
            .to_owned()
    }

    fn set_cookie_named(response: &Response, name: &str) -> Option<String> {
        response
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .find(|c| c.starts_with(&format!("{name}=")))
            .map(|c| c.split(';').next().unwrap().to_owned())
    }

    fn query_param(url: &str, name: &str) -> Option<String> {
        openidconnect::url::Url::parse(url)
            .ok()?
            .query_pairs()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.into_owned())
    }

    /// Drive the authorize URL a real `/auth/login` produced against the
    /// spawned mock IdP over the network, and pull `code`/`state` out of the
    /// `Location` it answers with. Nothing needs to listen on `REDIRECT_URI`
    /// — the code and state are read straight off the header, the same
    /// technique `mock-idp`'s own test suite uses.
    async fn authorize(authorize_url: &str) -> (String, String) {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let response = client.get(authorize_url).send().await.unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::FOUND);
        let location = response
            .headers()
            .get(reqwest::header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        (
            query_param(&location, "code").expect("mock IdP redirect carries a code"),
            query_param(&location, "state").expect("mock IdP redirect carries state"),
        )
    }

    // --- happy path --------------------------------------------------------

    #[tokio::test]
    async fn happy_path_login_then_callback_yields_a_session_the_refresh_endpoint_accepts() {
        let h = Harness::new().await;

        let login_response = h
            .send(get("/auth/login?return_to=/dashboard".to_owned()))
            .await;
        assert_eq!(login_response.status(), StatusCode::SEE_OTHER);
        let authorize_url = location(&login_response);
        assert!(authorize_url.starts_with(h.idp.base_url()));
        let txn_cookie =
            set_cookie_named(&login_response, "__Host-broker_txn").expect("txn cookie set");

        let (code, state_param) = authorize(&authorize_url).await;

        let callback_response = h
            .send(get_with_cookie(
                format!("/auth/callback?code={code}&state={state_param}"),
                &txn_cookie,
            ))
            .await;
        assert_eq!(callback_response.status(), StatusCode::SEE_OTHER);
        assert_eq!(location(&callback_response), "/dashboard");
        assert!(
            set_cookie_named(&callback_response, "__Host-broker_txn")
                .unwrap()
                .contains("__Host-broker_txn="),
            "the txn cookie must be expired on the way out"
        );
        let session_cookie = set_cookie_named(&callback_response, "__Host-broker_session")
            .expect("session cookie set");
        assert_eq!(h.sessions.len(), 1);

        let refresh_response = h
            .send(
                Request::builder()
                    .method("POST")
                    .uri("/session/refresh")
                    .header("sec-fetch-site", "same-origin")
                    .header("cookie", session_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
        assert_eq!(
            refresh_response.status(),
            StatusCode::OK,
            "the existing /session/refresh endpoint must accept the minted session"
        );

        h.shutdown().await;
    }

    // --- INV-3a: no txn cookie --------------------------------------------

    #[tokio::test]
    async fn callback_without_a_txn_cookie_is_rejected_and_creates_no_session() {
        let h = Harness::new().await;

        let response = h
            .send(get("/auth/callback?code=whatever&state=whatever".to_owned()))
            .await;

        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let dest = location(&response);
        assert!(dest.contains("/error"));
        assert!(dest.contains("error=oauth_error"));
        assert_eq!(h.sessions.len(), 0, "no session may be created");

        h.shutdown().await;
    }

    // --- INV-3c, at the HTTP layer: replaying a used callback -----------------

    #[tokio::test]
    async fn replaying_a_successful_callback_is_rejected_the_second_time() {
        let h = Harness::new().await;

        let login_response = h.send(get("/auth/login".to_owned())).await;
        let authorize_url = location(&login_response);
        let txn_cookie =
            set_cookie_named(&login_response, "__Host-broker_txn").expect("txn cookie set");
        let (code, state_param) = authorize(&authorize_url).await;
        let callback_uri = format!("/auth/callback?code={code}&state={state_param}");

        let first = h
            .send(get_with_cookie(callback_uri.clone(), &txn_cookie))
            .await;
        assert_eq!(first.status(), StatusCode::SEE_OTHER);
        assert_eq!(h.sessions.len(), 1);

        // The txn cookie itself was expired by the first response, but an
        // attacker replaying the request need only resend the ORIGINAL
        // cookie value, which is exactly what this does.
        let second = h.send(get_with_cookie(callback_uri, &txn_cookie)).await;
        assert!(location(&second).contains("/error"));
        assert_eq!(
            h.sessions.len(),
            1,
            "the replay must not mint a second session"
        );

        h.shutdown().await;
    }

    // --- the desktop handoff --------------------------------------------------

    #[tokio::test]
    async fn a_failed_desktop_login_reaches_the_app_with_the_providers_words() {
        let h = Harness::new().await;
        let attempt = "a".repeat(43);
        let login_response = h
            .send(get(format!("/auth/login?return_to=%2Fauth%2Fdesktop%3Fattempt%3D{attempt}")))
            .await;
        let txn_cookie = set_cookie_named(&login_response, "__Host-broker_txn").expect("txn cookie set");
        let response = h
            .send(get_with_cookie("/auth/callback?error=access_denied".to_owned(), &txn_cookie))
            .await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        match desktop::redeem(&attempt, T0.secs()) {
            Some(desktop::Outcome::Failed { detail, hint, .. }) => {
                assert!(detail.contains("access_denied"));
                assert!(hint.contains("declined"));
            }
            other => panic!("expected the failure, got {other:?}"),
        }
        h.shutdown().await;
    }

    // --- the `?error=` form -------------------------------------------------

    #[tokio::test]
    async fn an_idp_reported_error_is_redirected_without_a_session() {
        let h = Harness::new().await;

        let login_response = h.send(get("/auth/login".to_owned())).await;
        let txn_cookie =
            set_cookie_named(&login_response, "__Host-broker_txn").expect("txn cookie set");

        let response = h
            .send(get_with_cookie(
                "/auth/callback?error=access_denied".to_owned(),
                &txn_cookie,
            ))
            .await;

        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        assert!(location(&response).contains("error=oauth_error"));
        assert_eq!(h.sessions.len(), 0);

        h.shutdown().await;
    }

    // --- INV-4: no open redirect -------------------------------------------

    #[tokio::test]
    async fn a_hostile_return_to_never_reaches_the_login_redirect() {
        let h = Harness::new().await;

        for bad in [
            "//evil.example.com",
            "/\\evil.example.com",
            "https://evil.example.com",
        ] {
            let uri = format!("/auth/login?return_to={}", bad.replace('\\', "%5C"));
            let response = h.send(get(uri)).await;
            assert_eq!(
                response.status(),
                StatusCode::BAD_REQUEST,
                "return_to {bad:?} must be rejected, not redirected"
            );
            assert!(
                response.headers().get(header::LOCATION).is_none(),
                "a rejected return_to must never produce a Location header"
            );
        }

        h.shutdown().await;
    }

    #[tokio::test]
    async fn an_absent_return_to_is_accepted_and_falls_back_to_root_on_success() {
        let h = Harness::new().await;

        let login_response = h.send(get("/auth/login".to_owned())).await;
        assert_eq!(login_response.status(), StatusCode::SEE_OTHER);
        let authorize_url = location(&login_response);
        let txn_cookie =
            set_cookie_named(&login_response, "__Host-broker_txn").expect("txn cookie set");
        let (code, state_param) = authorize(&authorize_url).await;

        let callback_response = h
            .send(get_with_cookie(
                format!("/auth/callback?code={code}&state={state_param}"),
                &txn_cookie,
            ))
            .await;
        assert_eq!(location(&callback_response), "/");

        h.shutdown().await;
    }

    // --- cookie hardening (INV-1-shaped, for the txn cookie) ------------------

    #[tokio::test]
    async fn the_login_txn_cookie_is_hardened() {
        let h = Harness::new().await;
        let response = h.send(get("/auth/login".to_owned())).await;

        let cookies: Vec<String> = response
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok().map(str::to_owned))
            .collect();
        let txn = cookies
            .iter()
            .find(|c| c.starts_with("__Host-broker_txn="))
            .expect("txn cookie");
        assert!(txn.contains("; Secure"));
        assert!(txn.contains("; HttpOnly"));
        assert!(txn.contains("; SameSite=Lax"));
        assert!(txn.contains("; Path=/"));
        assert!(txn.contains("; Max-Age=600"));
        assert!(!txn.contains("Domain="), "__Host- forbids Domain");

        h.shutdown().await;
    }

    #[test]
    fn txn_cookie_name_drops_the_host_prefix_over_loopback() {
        let policy = SessionPolicy::default();
        let hardened = HttpConfig::new("https://app.example.com", &policy).unwrap();
        assert_eq!(txn_cookie_name(&hardened), "__Host-broker_txn");

        let dev = HttpConfig::new("http://localhost:5173", &policy).unwrap();
        assert_eq!(txn_cookie_name(&dev), "broker_txn");
        assert!(!txn_cookie(&dev, "x", 600).contains("Secure"));
    }

    fn held_failure(code: &str, detail: &str) -> String {
        let reference = random_id();
        failures().lock().unwrap().push_back(Failure { reference: reference.clone(), code: code.to_owned(), detail: detail.to_owned() });
        reference
    }

    async fn page(reference: Option<String>, accept: Option<&str>) -> (StatusCode, String) {
        let mut headers = HeaderMap::new();
        if let Some(accept) = accept {
            headers.insert(header::ACCEPT, accept.parse().unwrap());
        }
        let response = error_page(Query(ErrorPageQuery { reference }), headers).await;
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), 16384).await.unwrap();
        (status, String::from_utf8(body.to_vec()).unwrap())
    }

    #[tokio::test]
    async fn a_failed_sign_in_page_says_the_provider_message_and_the_fix() {
        let reference = held_failure("exchange_failed", "invalid_client: AADSTS700025: <b>public</b>");
        let (status, body) = page(Some(reference), None).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(body.contains("AADSTS700025"));
        assert!(body.contains("Allow public client flows"));
        assert!(body.contains("&lt;b&gt;public"));
        assert!(!body.contains("<b>public"));
    }

    #[tokio::test]
    async fn a_json_caller_gets_code_detail_and_hint() {
        let reference = held_failure("exchange_failed", "AADSTS7000215: invalid secret");
        let (status, body) = page(Some(reference), Some("application/json")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let json: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(json["error"], "exchange_failed");
        assert!(json["hint"].as_str().unwrap().contains("Value"));
    }

    #[tokio::test]
    async fn a_crafted_link_cannot_put_words_on_the_page() {
        let (_, body) = page(Some("<script>attacker text".to_owned()), None).await;
        assert!(body.contains("unknown_failure"));
        assert!(!body.contains("attacker"));
    }
}
