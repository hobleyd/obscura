//! Obscura's server. It stores what clients encrypted, checks who may fetch
//! and replace it, and can read none of it. The API is in `obscura_core::api`.

pub mod limit;
pub mod store;
pub mod web;

use axum::{
    Json, Router,
    extract::{ConnectInfo, DefaultBodyLimit, FromRequestParts, Path, Query, Request, State},
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode, Uri, header, request::Parts},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{delete, get, post, put},
};
use limit::{Challenges, Limiter};
use obscura_core::{
    Uuid,
    account::{AccountRecord, SignInChallenge},
    api::*,
    secret::random,
};
use serde::Deserialize;
use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use store::{Answer, Outcome, Refusal, SessionRow, Store};
use tower_http::{set_header::SetResponseHeaderLayer, timeout::TimeoutLayer};
use web::Web;

/// Room to import a whole vault in one commit.
const MAX_BODY: usize = 32 * 1024 * 1024;
/// For strangers: a new account and its empty vault take about 2 KiB.
const MAX_STRANGERS_BODY: usize = 16 * 1024;

pub struct App {
    store: Arc<Mutex<Store>>,
    /// The address clients use, which sign-ins are bound to.
    origin: String,
    /// Whether X-Real-IP comes from our own proxy. If not, anyone could send it.
    behind_proxy: bool,
    limiter: Limiter,
    challenges: Challenges,
    web: Web,
}

type Shared = State<Arc<App>>;

pub fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).expect("the clock is after 1970").as_secs()
}

pub fn random_token() -> String {
    data_encoding::BASE64URL_NOPAD.encode(&random::<32>())
}

#[derive(Debug)]
pub enum ApiError {
    Refused(Refusal),
    SignedOut,
    SignInFailed,
    Busy,
    Internal,
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, error) = match self {
            Self::Refused(Refusal::NotFound) => (StatusCode::NOT_FOUND, "not_found"),
            Self::Refused(Refusal::Conflict) => (StatusCode::CONFLICT, "conflict"),
            Self::Refused(Refusal::BadInvite) => (StatusCode::FORBIDDEN, "bad_invite"),
            Self::Refused(Refusal::Invalid(what)) => (StatusCode::UNPROCESSABLE_ENTITY, what),
            Self::SignedOut => (StatusCode::UNAUTHORIZED, "signed_out"),
            Self::SignInFailed => (StatusCode::FORBIDDEN, "sign_in_failed"),
            Self::Busy => (StatusCode::TOO_MANY_REQUESTS, "slow_down"),
            Self::Internal => (StatusCode::INTERNAL_SERVER_ERROR, "internal"),
        };
        (status, Json(Failure { error: error.into() })).into_response()
    }
}

impl From<rusqlite::Error> for ApiError {
    fn from(e: rusqlite::Error) -> Self {
        tracing::error!("database: {e}");
        Self::Internal
    }
}

type Reply<T> = Result<T, ApiError>;

impl App {
    pub fn new(store: Arc<Mutex<Store>>, origin: String, behind_proxy: bool) -> Self {
        Self {
            store,
            origin,
            behind_proxy,
            limiter: Limiter::default(),
            challenges: Challenges::default(),
            web: Web::default(),
        }
    }

    /// Offers the web app as well.
    pub fn with_web(self, web: Web) -> Self {
        Self { web, ..self }
    }

    /// Runs on a blocking thread: SQLite would hold up everyone else.
    async fn db<T: Send + 'static>(
        &self,
        f: impl FnOnce(&mut Store) -> rusqlite::Result<T> + Send + 'static,
    ) -> Reply<T> {
        let store = self.store.clone();
        let result = tokio::task::spawn_blocking(move || {
            // A panic part-way rolled its transaction back, so the store is still sound.
            f(&mut store.lock().unwrap_or_else(|poisoned| poisoned.into_inner()))
        })
        .await;
        match result {
            Ok(result) => Ok(result?),
            Err(e) => {
                tracing::error!("database task: {e}");
                Err(ApiError::Internal)
            }
        }
    }

    async fn ask<T: Send + 'static>(
        &self,
        f: impl FnOnce(&mut Store) -> Answer<T> + Send + 'static,
    ) -> Reply<T> {
        match self.db(f).await? {
            Outcome::Done(value) => Ok(value),
            Outcome::Refused(why) => Err(ApiError::Refused(why)),
        }
    }

    fn challenge(&self, nonce: &[u8], account: Uuid, device: Uuid) -> Reply<SignInChallenge> {
        let nonce =
            self.challenges.take(nonce, account, device, Instant::now()).ok_or(ApiError::SignInFailed)?;
        Ok(SignInChallenge { origin: self.origin.clone(), device, nonce })
    }
}

/// Someone signed in. Handlers that take one can't be reached otherwise.
struct Caller(SessionRow);

impl FromRequestParts<Arc<App>> for Caller {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, app: &Arc<App>) -> Reply<Self> {
        let token = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok()?.strip_prefix("Bearer "))
            .ok_or(ApiError::SignedOut)?
            .to_owned();
        let session = app.db(move |s| s.session(&token, unix_now())).await?;
        session.map(Caller).ok_or(ApiError::SignedOut)
    }
}

async fn limit(State(app): Shared, headers: HeaderMap, request: Request, next: Next) -> Response {
    let peer = request.extensions().get::<ConnectInfo<SocketAddr>>().map(|c| c.0.ip());
    let forwarded = || headers.get("x-real-ip")?.to_str().ok()?.parse().ok();
    let client = if app.behind_proxy { forwarded().or(peer) } else { peer };
    match client {
        Some(client) if app.limiter.allow(client, Instant::now()) => next.run(request).await,
        _ => ApiError::Busy.into_response(),
    }
}

pub fn router(app: Arc<App>) -> Router {
    let open = Router::new()
        .route("/register", post(register))
        .route("/challenge", post(challenge))
        .route("/sign-in", post(sign_in))
        .route("/accounts/{id}", get(record))
        .layer(DefaultBodyLimit::max(MAX_STRANGERS_BODY))
        .layer(middleware::from_fn_with_state(app.clone(), limit));
    let signed_in = Router::new()
        .route("/account", put(replace_record))
        .route("/devices", get(devices))
        .route("/devices/{id}", delete(sign_out))
        .route("/vaults", get(vaults).post(add_vault))
        .route("/vaults/{id}", get(contents))
        .route("/vaults/{id}/commits", post(commit));
    let header =
        |name: HeaderName, value| SetResponseHeaderLayer::overriding(name, HeaderValue::from_static(value));
    Router::new()
        .nest("/api/v1", open.merge(signed_in))
        .route("/healthz", get(health))
        .fallback_service(get(web_file).with_state(app.clone()))
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .layer(TimeoutLayer::with_status_code(StatusCode::REQUEST_TIMEOUT, Duration::from_secs(60)))
        .layer(header(header::CACHE_CONTROL, "no-store"))
        .layer(header(header::X_CONTENT_TYPE_OPTIONS, "nosniff"))
        .layer(SetResponseHeaderLayer::if_not_present(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static("default-src 'none'; frame-ancestors 'none'"),
        ))
        .layer(header(header::REFERRER_POLICY, "no-referrer"))
        .with_state(app)
}

async fn web_file(State(app): Shared, uri: Uri) -> Response {
    app.web.get(&uri)
}

async fn health(State(app): Shared) -> Reply<&'static str> {
    app.db(|s| s.record(Uuid::nil())).await?;
    Ok("ok")
}

fn usable(record: &AccountRecord) -> Reply<()> {
    record.check().map_err(|_| ApiError::Refused(Refusal::Invalid("account")))
}

async fn register(State(app): Shared, Json(r): Json<Register>) -> Reply<StatusCode> {
    usable(&r.record)?;
    app.ask(move |s| s.register(&r.invite, &r.record, &r.vault, unix_now())).await?;
    Ok(StatusCode::CREATED)
}

/// Says the same whether or not the account exists.
async fn challenge(State(app): Shared, Json(r): Json<ChallengeRequest>) -> Reply<Json<Challenge>> {
    let nonce = app.challenges.issue(r.account, r.device, Instant::now()).ok_or(ApiError::Busy)?;
    Ok(Json(Challenge { nonce: nonce.to_vec() }))
}

async fn sign_in(State(app): Shared, Json(r): Json<SignIn>) -> Reply<Json<Session>> {
    let challenge = app.challenge(&r.nonce, r.account, r.device)?;
    let record = app.db(move |s| s.record(r.account)).await?.ok_or(ApiError::SignInFailed)?;
    if challenge.verify(r.account, &record.sign_in_key, &r.signature).is_err() {
        tracing::warn!(account = %r.account, "failed sign-in");
        return Err(ApiError::SignInFailed);
    }
    let token = random_token();
    let name: String = r.device_name.chars().filter(|c| !c.is_control()).take(100).collect();
    let stored = token.clone();
    let expires = app.db(move |s| s.start_session(&stored, r.account, r.device, &name, unix_now())).await?;
    tracing::info!(account = %r.account, device = %r.device, "signed in");
    Ok(Json(Session { token, expires }))
}

/// Open to anyone who knows the id, which is random: a new device needs this
/// before it can sign in. It is useless without the password and secret key.
async fn record(State(app): Shared, Path(id): Path<Uuid>) -> Reply<Json<AccountRecord>> {
    app.db(move |s| s.record(id)).await?.map(Json).ok_or(ApiError::Refused(Refusal::NotFound))
}

async fn replace_record(
    State(app): Shared,
    Caller(by): Caller,
    Json(r): Json<ReplaceRecord>,
) -> Reply<StatusCode> {
    usable(&r.record)?;
    let challenge = app.challenge(&r.nonce, by.account, by.device)?;
    let old = app.db(move |s| s.record(by.account)).await?.ok_or(ApiError::SignInFailed)?;
    if r.record.account != by.account
        || challenge
            .verify_replacement(&r.record, &Moved::digest(&r.vaults), &old.sign_in_key, &r.signature)
            .is_err()
    {
        return Err(ApiError::SignInFailed);
    }
    app.ask(move |s| s.replace_record(&old, &r.record, &r.vaults)).await?;
    tracing::info!(account = %by.account, "account record replaced");
    Ok(StatusCode::NO_CONTENT)
}

async fn devices(State(app): Shared, Caller(by): Caller) -> Reply<Json<Vec<Device>>> {
    Ok(Json(app.db(move |s| s.devices(&by, unix_now())).await?))
}

async fn sign_out(State(app): Shared, Caller(by): Caller, Path(device): Path<Uuid>) -> Reply<StatusCode> {
    app.ask(move |s| s.sign_out(by.account, device)).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn vaults(State(app): Shared, Caller(by): Caller) -> Reply<Json<Vec<VaultSummary>>> {
    Ok(Json(app.db(move |s| s.vaults(by.account)).await?))
}

async fn add_vault(State(app): Shared, Caller(by): Caller, Json(v): Json<NewVault>) -> Reply<StatusCode> {
    app.ask(move |s| s.add_vault(by.account, &v)).await?;
    Ok(StatusCode::CREATED)
}

#[derive(Deserialize)]
struct Since {
    #[serde(default)]
    since: u64,
}

async fn contents(
    State(app): Shared,
    Caller(by): Caller,
    Path(vault): Path<Uuid>,
    Query(q): Query<Since>,
) -> Reply<Json<VaultContents>> {
    Ok(Json(app.ask(move |s| s.contents(by.account, vault, q.since)).await?))
}

async fn commit(
    State(app): Shared,
    Caller(by): Caller,
    Path(vault): Path<Uuid>,
    Json(c): Json<CommitRequest>,
) -> Reply<StatusCode> {
    app.ask(move |s| s.commit(by.account, vault, &c)).await?;
    Ok(StatusCode::NO_CONTENT)
}
