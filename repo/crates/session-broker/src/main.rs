//! The `session-broker` binary: config → store → rehydrate → session map →
//! custody + keepalive → two listeners → serve.
//!
//! ## The two listeners, and why they are separate
//!
//! * `bind_addr` carries `/auth/*`, `/session/*` and `/logout` — the browser's
//!   surface, reached through the SPA's own origin (INV-10, ADR-0012).
//! * `internal_bind_addr` carries `/internal/token` — the backend surface
//!   (INV-11). Separate so a hardened deployment can keep it off the public
//!   interface entirely; the lane still requires dual authentication either
//!   way, because a bind address is a deployment promise, not an enforced one.
//!
//! ## Boot order is load-bearing
//!
//! The store opens (which loads the custody encryption key), then sessions are
//! rehydrated from it, then the keepalive schedule is rebuilt, and only then do
//! the listeners start. Serving before rehydration would answer a live cookie
//! with "unknown session" and log the user out on a deploy — the exact failure
//! the durable token hashes exist to prevent.
//!
//! ## Still not wired, stated plainly
//!
//! * The `/proxy/*` browser lane (ADR-0007's other half) is not built. Nothing
//!   depends on it: backends use `/internal/token`.
//! * The `/proxy/*` browser lane is the only piece still unbuilt; see above.

use std::sync::Arc;

use axum::extract::Extension;
use session_broker::clock::{Clock, SystemClock, Timestamp};
use session_broker::config::BrokerConfig;
use session_broker::custody::{CustodySink, OidcUpstream, ScheduleRequest};
use session_broker::http::events::SessionEvents;
use session_broker::http::internal::InternalState;
use session_broker::http::{self, AppState, HttpConfig};
use session_broker::keepalive::{KeepalivePolicy, KeepaliveWorker, RandJitter};
use session_broker::providers::ProviderRegistry;
use session_broker::session::{Generation, RestoredSession, SessionMap};
use session_broker::store::{self, writer::Writer, Reader};
use session_broker::token::TokenHash;

/// How often the keepalive worker wakes when nothing arrives on its channel.
/// Short enough that a due custody is refreshed promptly, long enough to cost
/// nothing while idle.
const KEEPALIVE_IDLE_TICK: std::time::Duration = std::time::Duration::from_secs(5);

/// How often the audit retention sweep runs. Hourly is far more often than a
/// 90-day window needs; the point is that a broker which has been up for months
/// never accumulates a day's worth of overdue rows to delete in one transaction.
const AUDIT_PRUNE_INTERVAL: std::time::Duration = std::time::Duration::from_secs(3600);

/// How often the reaper sweeps. Frequent enough that a busy deployment never
/// accumulates a big deletion, rare enough to cost nothing while idle.
const REAP_INTERVAL: std::time::Duration = std::time::Duration::from_secs(600);

/// INV-3's login-transaction TTL. A txn older than this is single-use-expired
/// and can never be redeemed, so it is pure residue.
const TXN_TTL_SECS: u64 = 600;

/// How often a due verbosity override is checked for expiry. The deadline is
/// enforced by a timer rather than on the next admin request, because the
/// console tab that raised the level is usually closed by the time it matters.
const LOG_OVERRIDE_TICK: std::time::Duration = std::time::Duration::from_secs(15);

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Config is loaded BEFORE the subscriber, because the subscriber is now
    // configurable. A parse error here therefore has to survive going to stderr
    // unadorned — which it does, and which is better than installing a
    // subscriber the operator did not ask for in order to complain about the
    // one they did.
    // Operator subcommands run before anything else is built: they touch only
    // the keyfile and the store, and must work with the broker stopped.
    if let Some(code) = run_subcommand(std::env::args().skip(1).collect())? {
        std::process::exit(code);
    }
    let config = BrokerConfig::load()?;
    let log = session_broker::telemetry::init(config.log.clone())?;
    let metrics = session_broker::telemetry::Metrics::new();
    let policy = config.session_policy();
    tracing::info!(
        format = config.log.format.as_str(),
        filter = %config.log.default_filter,
        file = config.log.file.as_ref().map(|p| p.display().to_string()).unwrap_or_else(|| "-".to_owned()),
        metrics = config.metrics_enabled,
        audit_retention_days = config.audit.retention_days,
        "observability configured"
    );
    if config.audit.retention_days == 0 {
        // Loud, because it is a deliberate choice with an unbounded consequence:
        // the audit table grows forever inside the same SQLite file that holds
        // custody, and nobody notices until the volume is full.
        tracing::warn!(
            "audit_retention_days = 0: the audit table will never be pruned. \
             This is a supported choice, but the store's growth is now unbounded."
        );
    }

    // Fails loudly here rather than at the first request: a base_url that would
    // silently downgrade every cookie is a configuration bug, not a runtime one.
    let http_config = HttpConfig::new(&config.base_url, &policy)?;

    // Two connections: one owned by the writer thread (all mutations), one
    // behind the read handle (keepalive + the internal lane). WAL journalling
    // is what lets those run concurrently without contending.
    let write_conn = store::open(&config.db_path, &config.keyfile_path)?;
    let read_conn = store::open(&config.db_path, &config.keyfile_path)?;
    tracing::info!(db = %config.db_path.display(), "store opened and migrated");

    let writer = Writer::spawn(write_conn);
    let writer_handle = writer.handle();
    // After a `rotate-key` and restart, move every custody row onto the new key
    // so the old one can be retired. A no-op when nothing is stale.
    writer_handle.enqueue(store::writer::Command::Reseal);
    let reader = Arc::new(Reader::new(read_conn));

    let audit = session_broker::audit::AuditSink::new(
        writer_handle.clone(),
        metrics.clone(),
        config.audit.clone(),
    );

    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let now = clock.now();

    // The token issuer's signing keys: loaded, and the first one created if the
    // store has none. Off unless `token_issuer` and `issuer_audiences` are set,
    // and a failure here costs token issuance only: sessions and custody do not
    // depend on it, so the broker still starts.
    let issuer = config.issuer.as_ref().and_then(|cfg| {
        if cfg.is_plaintext_off_loopback() {
            tracing::warn!(
                issuer = %cfg.issuer,
                "token_issuer is http:// off loopback: verifiers fetch the signing keys \
                 over plaintext, so anyone on the path can substitute their own"
            );
        }
        match session_broker::issuer::bootstrap(
            reader.clone(),
            writer_handle.clone(),
            Some(audit.clone()),
            clock.clone(),
            cfg.key_policy(),
        ) {
            Ok(signer) => Some(session_broker::issuer::IssuerHandle {
                signer,
                config: Arc::new(cfg.clone()),
                // Wrong secrets on `/auth/token`, per client id: the same
                // budget as a wrong backend or admin key.
                client_failures: config.rate_limit.enabled.then(|| {
                    Arc::new(session_broker::ratelimit::Limiter::new(
                        session_broker::ratelimit::Quota::new(
                            config.rate_limit.auth_failure_burst,
                            config.rate_limit.auth_failure_per_secs,
                        ),
                        config.rate_limit.max_tracked,
                    ))
                }),
            }),
            Err(e) => {
                tracing::error!(error = %e, "signing keys could not be loaded; token issuance is off");
                None
            }
        }
    });

    let sessions = Arc::new(SessionMap::with_durability(policy, writer_handle.clone()));
    let restored = rehydrate_sessions(&reader, &sessions);
    tracing::info!(sessions = restored, "sessions rehydrated");

    // Installed before anything can kill a session, so no death goes
    // unannounced. Purely a latency optimisation — the 401 on the next request
    // is still what enforces a revocation (INV-7).
    let events = SessionEvents::new();
    sessions.set_observer(events.clone());

    // The config-file provider is discovered now and a failure there stops the
    // boot, as it always has. Providers from the store connect on first use, so
    // one unreachable IdP cannot keep the broker down. No provider at all is a
    // valid boot: login answers `no_providers` by name.
    let redirect_uri = config
        .oidc
        .redirect_uri
        .clone()
        .unwrap_or_else(|| format!("{}/auth/callback", config.base_url.trim_end_matches('/')));
    let provider_rows = reader.with(session_broker::store::repo::list_providers)?;
    if provider_rows.iter().any(|p| p.id == "native") {
        return Err("OIDC provider id native conflicts with the reserved account namespace".into());
    }
    let providers =
        Arc::new(ProviderRegistry::boot(&config.oidc, provider_rows, redirect_uri).await?);
    tracing::info!(
        issuer = config.oidc.issuer_url.as_deref().unwrap_or("<none>"),
        providers = providers.enabled().len(),
        "identity providers loaded"
    );
    if providers.enabled().is_empty() {
        tracing::warn!("no external identity provider is enabled");
    }

    let (schedule_tx, schedule_rx) = tokio::sync::mpsc::unbounded_channel::<ScheduleRequest>();
    let custody_sink = CustodySink::new(writer_handle.clone(), schedule_tx);

    let upstream = Arc::new(OidcUpstream::new(
        providers.clone(),
        reader.clone(),
        writer_handle.clone(),
        clock.clone(),
    ));
    let mut worker = KeepaliveWorker::new(
        KeepalivePolicy {
            // One policy decision spans both modules — a revoked upstream grant
            // has to mean the same thing to the worker and to the session map,
            // or sessions would outlive the grant they depend on (ADR-0011).
            on_upstream_revoked: policy.on_upstream_revoked,
            ..KeepalivePolicy::default()
        },
        sessions.clone(),
        clock.clone(),
        Arc::new(RandJitter),
        upstream,
    )
    .with_observability(metrics.clone(), Some(audit.clone()))
    .with_durability(writer_handle.clone());
    let scheduled = restore_keepalive_schedule(&reader, &mut worker, now);
    tracing::info!(custodies = scheduled, "keepalive schedule rebuilt");
    tokio::spawn(run_keepalive(worker, schedule_rx));

    // --- rate limiting (M6) ------------------------------------------------
    //
    // Two limiters, because they defend different things at different rates:
    // login mints a durable transaction, a wrong key is a guess.
    let rl = &config.rate_limit;
    let build_limit = |quota: session_broker::ratelimit::Quota,
                       source: session_broker::ratelimit::ClientSource,
                       lane: &'static str| {
        rl.enabled.then(|| http::guards::RateLimit {
            limiter: Arc::new(session_broker::ratelimit::Limiter::new(
                quota,
                rl.max_tracked,
            )),
            source,
            metrics: metrics.clone(),
            lane,
        })
    };

    // The internal lane keys on the PEER: backends connect to it directly, so
    // the peer is the caller.
    let internal_rate_limit = build_limit(
        session_broker::ratelimit::Quota::new(rl.auth_failure_burst, rl.auth_failure_per_secs),
        session_broker::ratelimit::ClientSource::Peer,
        "internal",
    );
    let admin_rate_limit = build_limit(
        session_broker::ratelimit::Quota::new(rl.auth_failure_burst, rl.auth_failure_per_secs),
        session_broker::ratelimit::ClientSource::Peer,
        "admin",
    );

    // The public lane needs a configured client-IP header, or it is left OFF.
    // Behind an edge every request shares one peer, so keying on it would put
    // the whole user base in one bucket and the first trip would lock everyone
    // out — strictly worse than not limiting.
    let public_rate_limit = match (&rl.client_ip_header, rl.enabled) {
        (Some(header), true) => build_limit(
            session_broker::ratelimit::Quota::new(rl.login_burst, rl.login_per_secs),
            session_broker::ratelimit::ClientSource::Header(header.clone()),
            "public",
        ),
        (None, true) => {
            tracing::info!(
                "public-lane rate limiting is off: set rate_limit_client_ip_header to the \
                 header your edge appends (e.g. x-forwarded-for). Without it every request \
                 shares one peer, so a limiter there would throttle the whole user base together"
            );
            None
        }
        (_, false) => None,
    };

    let native = http::native::Native::open(
        &config.db_path.with_extension("accounts.sqlite3"),
        config.webauthn_origin.as_deref().unwrap_or(&config.base_url),
    )?;
    let state = AppState {
        sessions: sessions.clone(),
        clock: clock.clone(),
        config: Arc::new(http_config),
        custody: Some(custody_sink),
        audit: Some(audit.clone()),
        metrics: metrics.clone(),
        rate_limit: public_rate_limit,
        issuer: issuer.clone(),
    };

    let internal_state = InternalState {
        sessions: sessions.clone(),
        reader: reader.clone(),
        clock: clock.clone(),
        api_key: config
            .broker_api_key
            .as_ref()
            .map(|k| Arc::from(k.expose())),
        writer: Some(writer_handle.clone()),
        last_touch: Default::default(),
        metrics: metrics.clone(),
        audit: Some(audit.clone()),
        rate_limit: internal_rate_limit,
    };
    if internal_state.api_key.is_none() {
        tracing::warn!(
            "no broker_api_key configured: /internal/token will refuse every request, so \
             backend services cannot obtain upstream tokens on a user's behalf"
        );
    }

    let app = session_broker::telemetry::http::instrument_router(
        http::router(state)
            .layer(Extension(native.clone()))
            .layer(Extension(providers.clone()))
            .layer(Extension(events.clone())),
        "public",
        metrics.clone(),
    );
    // The admin lane shares the internal listener: both are operator surfaces
    // that must not be internet-reachable, and giving them one bind address
    // means one firewall rule to get wrong instead of two.
    let admin_state = http::admin::AdminState {
        sessions: sessions.clone(),
        reader: reader.clone(),
        writer: writer_handle.clone(),
        clock: clock.clone(),
        admin_key: config.admin_api_key.as_ref().map(|k| Arc::from(k.expose())),
        audit: Some(audit.clone()),
        log: Some(log.clone()),
        metrics: metrics.clone(),
        rate_limit: admin_rate_limit,
        issuer: issuer.as_ref().map(|h| h.signer.clone()),
        providers: providers.clone(),
    };
    if admin_state.admin_key.is_none() {
        tracing::warn!(
            "no admin_api_key configured: /admin/* is disabled, so keys and sessions \
             cannot be managed from the console"
        );
    }
    // `/authz` shares the internal listener and the internal state: it is the
    // edge's per-request check, and the edge is a backend like any other.
    let mut internal_app = http::internal::router(internal_state.clone())
        .merge(http::authz::router(internal_state.clone()))
        .merge(http::admin::router(admin_state).layer(Extension(native)));
    let draining = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let ops_state = http::ops::OpsState {
        metrics: metrics.clone(),
        events: events.clone(),
        log: Some(log.clone()),
        audit: Some(audit.clone()),
        writer: Some(writer_handle.clone()),
        draining: draining.clone(),
    };
    // `/readyz` is always on; `/metrics` is optional. Both sit on the internal
    // listener, unauthenticated, next to the lanes the network already has to
    // protect (see `http::ops`).
    let mut ops_router =
        axum::Router::new().route("/readyz", axum::routing::get(http::ops::readyz));
    if config.metrics_enabled {
        ops_router = ops_router.route("/metrics", axum::routing::get(http::ops::metrics));
    }
    internal_app = internal_app.merge(
        ops_router
            .with_state(internal_state)
            .layer(Extension(ops_state)),
    );
    let internal_app = session_broker::telemetry::http::instrument_router(
        internal_app,
        "internal",
        metrics.clone(),
    );

    let listener = tokio::net::TcpListener::bind(config.bind_addr).await?;
    let internal_listener = tokio::net::TcpListener::bind(config.internal_bind_addr).await?;
    tracing::info!(
        addr = %config.bind_addr,
        internal_addr = %config.internal_bind_addr,
        base_url = %config.base_url,
        "session-broker listening"
    );

    // Two background timers, both cheap and both about the observability plane
    // keeping its own promises: the retention window is real, and a raised log
    // level comes back down on its own.
    tokio::spawn(run_audit_pruner(
        audit.clone(),
        issuer.as_ref().map(|h| h.signer.clone()),
        clock.clone(),
    ));
    tokio::spawn(run_reaper(
        writer_handle.clone(),
        sessions.clone(),
        clock.clone(),
        config.reap_after_secs,
    ));
    tokio::spawn(run_log_override_expiry(log.clone(), clock.clone()));

    // Outermost layer on both listeners: body ceiling, handler deadline and
    // response headers. HSTS is only asserted when this origin really is HTTPS.
    let hardening = http::hardening::Hardening {
        max_body_bytes: config.max_body_bytes,
        request_timeout: std::time::Duration::from_secs(config.request_timeout_secs),
        hsts: false,
    };
    let app = http::hardening::apply(
        app,
        http::hardening::Hardening {
            hsts: config.base_url.starts_with("https://"),
            ..hardening.clone()
        },
    );
    let internal_app = http::hardening::apply(internal_app, hardening);

    // One signal, observed by both listeners and by the main task. `draining`
    // flips first so `/readyz` fails while in-flight requests still finish.
    let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);
    tokio::spawn({
        let draining = draining.clone();
        let delay = std::time::Duration::from_secs(config.shutdown_drain_delay_secs);
        async move {
            shutdown_signal().await;
            draining.store(true, std::sync::atomic::Ordering::Relaxed);
            // Unready first, closed later: see `shutdown_drain_delay_secs`.
            tokio::time::sleep(delay).await;
            let _ = stop_tx.send(true);
        }
    });
    let stopped = |mut rx: tokio::sync::watch::Receiver<bool>| async move {
        let _ = rx.wait_for(|stop| *stop).await;
    };

    // `into_make_service_with_connect_info` is what puts the peer address in
    // request extensions; without it `guards::PeerAddr` is always `None` and
    // every limiter silently does nothing.
    let mut public = tokio::spawn({
        let stop = stopped(stop_rx.clone());
        async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .with_graceful_shutdown(stop)
            .await
        }
    });
    let mut internal = tokio::spawn({
        let stop = stopped(stop_rx.clone());
        async move {
            axum::serve(
                internal_listener,
                internal_app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .with_graceful_shutdown(stop)
            .await
        }
    });

    // Either listener dying on its own is fatal. A broker serving logins but not
    // token exchange (or the reverse) is half-broken in a way that looks healthy
    // to anything checking only one of them. `biased` so a requested shutdown is
    // never mistaken for that.
    tokio::select! {
        biased;
        _ = stop_rx.wait_for(|stop| *stop) => {
            let grace = std::time::Duration::from_secs(config.shutdown_grace_secs);
            tracing::info!(grace_secs = config.shutdown_grace_secs, "shutdown requested; draining");
            let drained = async {
                let _ = tokio::join!(&mut public, &mut internal);
            };
            // Open SSE streams never end by themselves, so the drain is bounded:
            // better to cut them than to be SIGKILLed mid-flush by the
            // orchestrator, which is what loses the write-behind queue.
            if tokio::time::timeout(grace, drained).await.is_err() {
                tracing::warn!("drain did not finish within the grace period; closing anyway");
            }
        }
        result = &mut public => result??,
        result = &mut internal => result??,
    }

    // Dropping the writer flushes and joins its thread, so a graceful exit does
    // not lose the last batch.
    drop(writer);
    Ok(())
}

/// Operator subcommands: `rotate-key` (custody encryption key) and
/// `rotate-signing-key` (token-signing key).
///
/// Returns `Some(exit_code)` when a subcommand ran, `None` to start the server.
fn run_subcommand(args: Vec<String>) -> Result<Option<i32>, Box<dyn std::error::Error>> {
    let Some(command) = args.first() else {
        return Ok(None);
    };
    match command.as_str() {
        "rotate-key" => {
            let config = BrokerConfig::load()?;
            let id = store::crypto::rotate_keyfile(&config.keyfile_path)?;
            println!(
                "key {id} is now the active key in {}.\n\
                 Restart the broker: at boot it reseals every stored upstream token under it.\n\
                 Keep the old keys in the file until the log reports no unreadable rows \
                 and a restart reseals 0; only then may they be removed.",
                config.keyfile_path.display()
            );
            Ok(Some(0))
        }
        "rotate-signing-key" => {
            let immediate = match args.get(1).map(String::as_str) {
                None => false,
                Some("--now") => true,
                Some(other) => {
                    eprintln!("unknown argument {other:?}; `rotate-signing-key` takes only --now");
                    return Ok(Some(2));
                }
            };
            let config = BrokerConfig::load()?;
            let rotation = rotate_signing_key(&config, immediate)?;
            if rotation.immediate {
                println!(
                    "signing key {} signs from now, and every older key is no longer published.\n\
                     Tokens issued before this are invalid; verifiers reject new ones until they \
                     next refresh their key set.",
                    rotation.kid
                );
            } else {
                println!(
                    "signing key {} is published now and starts signing at {} (epoch seconds).\n\
                     Older keys stay published until {}.",
                    rotation.kid, rotation.activate_at, rotation.previous_retire_at
                );
            }
            println!("A running broker picks this up within a minute; no restart is needed.");
            Ok(Some(0))
        }
        "help" | "--help" | "-h" => {
            println!(
                "session-broker [rotate-key | rotate-signing-key [--now]]\n\n  \
                 (no argument)       run the broker\n  \
                 rotate-key          generate a new custody encryption key and make it the \
                 active one\n  \
                 rotate-signing-key  add a token-signing key that takes over after the publish \
                 lead (a day);\n                      \
                 with --now it takes over at once and older keys are unpublished"
            );
            Ok(Some(0))
        }
        other => {
            eprintln!("unknown argument {other:?}; try `session-broker help`");
            Ok(Some(2))
        }
    }
}

/// `session-broker rotate-signing-key [--now]`: the same rotation as
/// `POST /admin/signing-keys/rotate`, for when the admin lane is not reachable
/// or the broker is stopped. It opens the store itself; with a broker running
/// against the same file the write simply queues behind the broker's own.
fn rotate_signing_key(
    config: &BrokerConfig,
    immediate: bool,
) -> Result<session_broker::issuer::Rotation, Box<dyn std::error::Error>> {
    let writer = Writer::spawn(store::open(&config.db_path, &config.keyfile_path)?);
    let reader = Arc::new(Reader::new(store::open(
        &config.db_path,
        &config.keyfile_path,
    )?));
    let audit = session_broker::audit::AuditSink::new(
        writer.handle(),
        session_broker::telemetry::Metrics::new(),
        config.audit.clone(),
    );
    let issuer = session_broker::issuer::Issuer::open(
        reader,
        writer.handle(),
        Some(audit),
        Arc::new(SystemClock),
        config
            .issuer
            .as_ref()
            .map(|cfg| cfg.key_policy())
            .unwrap_or_default(),
    )?;
    Ok(issuer.rotate(immediate.then_some(0), "cli")?)
}

/// Resolves on SIGTERM (what an orchestrator sends) or Ctrl-C.
async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        match signal(SignalKind::terminate()) {
            Ok(mut term) => {
                tokio::select! {
                    _ = term.recv() => {}
                    _ = tokio::signal::ctrl_c() => {}
                }
            }
            Err(e) => {
                tracing::error!(error = %e, "could not install the SIGTERM handler; Ctrl-C only");
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// The reaper (M6): drop what is provably dead, in memory and on disk.
///
/// Two halves that must both run. `SessionMap::sweep` frees the in-memory
/// entries — otherwise a long-running broker holds every session it has ever
/// issued — and the store command removes the durable rows. Neither is a
/// substitute for the other: memory is rebuilt from disk on restart, and disk
/// is never re-read while running.
async fn run_reaper(
    writer: session_broker::store::writer::WriterHandle,
    sessions: Arc<SessionMap>,
    clock: Arc<dyn Clock>,
    reap_after_secs: u64,
) {
    if reap_after_secs == 0 {
        // Loud, because the consequence is unbounded and silent: the session and
        // generation tables are the largest in the file, and every dead session
        // pins a custody row holding an encrypted refresh token.
        tracing::warn!(
            target: "broker::reaper",
            "reap_after_secs = 0: dead session rows are never removed and the store grows without bound"
        );
        return;
    }
    loop {
        let now = clock.now();
        let (dropped_sessions, retired_gens) = sessions.sweep(now);
        if dropped_sessions > 0 || retired_gens > 0 {
            tracing::debug!(
                target: "broker::reaper",
                dropped_sessions,
                retired_gens,
                "in-memory sweep"
            );
        }
        writer.enqueue(session_broker::store::writer::Command::Reap {
            dead_before: Timestamp(now.secs() - reap_after_secs as i64),
            txn_before: Timestamp(now.secs() - TXN_TTL_SECS as i64),
        });
        tokio::time::sleep(REAP_INTERVAL).await;
    }
}

/// Prune audit rows past the retention window (ADR-0015).
///
/// The same hourly tick removes signing keys past their `retire_at`. That is
/// separate from audit retention: it runs even when `audit_retention_days = 0`.
async fn run_audit_pruner(
    audit: session_broker::audit::AuditSink,
    issuer: Option<Arc<session_broker::issuer::Issuer>>,
    clock: Arc<dyn Clock>,
) {
    loop {
        // Swept at boot as well as hourly: a broker that is restarted more often
        // than the interval would otherwise never prune at all.
        audit.prune(clock.now());
        if let Some(issuer) = issuer.clone() {
            // The prune waits on the writer's ack, so it runs off the runtime's
            // worker threads.
            let _ = tokio::task::spawn_blocking(move || issuer.prune_retired()).await;
        }
        tokio::time::sleep(AUDIT_PRUNE_INTERVAL).await;
    }
}

/// Restore the configured log filter once a temporary override falls due.
async fn run_log_override_expiry(
    log: Arc<session_broker::telemetry::LogControl>,
    clock: Arc<dyn Clock>,
) {
    loop {
        tokio::time::sleep(LOG_OVERRIDE_TICK).await;
        log.expire_due_override(clock.now().secs());
    }
}

/// Rebuild the in-memory session map from durable rows.
fn rehydrate_sessions(reader: &Reader, sessions: &SessionMap) -> usize {
    let loaded = reader.with(store::repo::rehydrate);
    let rows = match loaded {
        Ok(rows) => rows,
        // Booting with an empty map is survivable — everyone logs in again —
        // whereas refusing to boot leaves the service down entirely. Loud, not
        // fatal.
        Err(e) => {
            tracing::error!(error = %e, "could not rehydrate sessions; starting empty");
            return 0;
        }
    };

    let mut restored = 0;
    for entry in rows {
        let gens: Vec<Generation> = entry
            .generations
            .iter()
            .map(|g| Generation {
                gen_no: g.gen_no,
                token_hash: TokenHash::from_stored_bytes(g.token_hash),
                created_at: g.created_at,
                active_until: g.active_until,
                superseded_at: g.superseded_at,
            })
            .collect();

        if sessions.rehydrate_session(RestoredSession {
            sid: entry.session.sid.clone(),
            custody: entry.session.custody_id.clone(),
            sub: entry.session.sub.clone(),
            current_gen: entry.session.current_gen,
            idle_exp: entry.session.idle_exp,
            absolute_exp: entry.session.absolute_exp,
            gens,
        }) {
            restored += 1;
        }
    }
    restored
}

/// Rebuild the keepalive heap from `custody_sched` (§5).
///
/// Anything already overdue is spread across a 30-second window rather than
/// fired at once: after an outage every custody in the fleet is overdue
/// simultaneously, and a synchronous stampede is how a recovering deployment
/// turns itself into a rate-limited one.
fn restore_keepalive_schedule<U: session_broker::keepalive::Upstream>(
    reader: &Reader,
    worker: &mut KeepaliveWorker<U>,
    now: Timestamp,
) -> usize {
    const STAMPEDE_SPREAD_SECS: u64 = 30;

    let loaded = reader.with(store::repo::live_custody_schedules);
    let rows = match loaded {
        Ok(rows) => rows,
        Err(e) => {
            tracing::error!(error = %e, "could not rebuild the keepalive schedule");
            return 0;
        }
    };

    let count = rows.len();
    let scheduler = worker.scheduler_mut();
    for (index, row) in rows.into_iter().enumerate() {
        let next_refresh = if row.next_refresh.secs() <= now.secs() {
            let spread = (index as u64 * STAMPEDE_SPREAD_SECS) / (count as u64).max(1);
            now.plus_secs(spread)
        } else {
            row.next_refresh
        };
        scheduler.insert_restored(row.custody_id, row.status, row.access_exp, next_refresh);
    }
    count
}

/// The worker's sleep loop: accept newly created custodies, and tick whenever
/// something is due.
async fn run_keepalive<U: session_broker::keepalive::Upstream>(
    mut worker: KeepaliveWorker<U>,
    mut schedule_rx: tokio::sync::mpsc::UnboundedReceiver<ScheduleRequest>,
) {
    loop {
        tokio::select! {
            incoming = schedule_rx.recv() => match incoming {
                Some(request) => {
                    worker.scheduler_mut().insert(
                        request.custody,
                        request.issued_at,
                        request.lifetime_secs,
                        &RandJitter,
                    );
                }
                // Every sink has been dropped, which only happens at shutdown.
                None => return,
            },
            _ = tokio::time::sleep(KEEPALIVE_IDLE_TICK) => {
                let handled = worker.tick().await;
                if handled > 0 {
                    tracing::debug!(handled, "keepalive refreshed custodies");
                }
            }
        }
    }
}
