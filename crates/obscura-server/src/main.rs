use anyhow::{Context, bail, ensure};
use obscura_core::Uuid;
use obscura_server::{
    App, random_token, router,
    store::{DbKey, Store, verify},
    unix_now,
    web::Web,
};
use std::{
    env,
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};
use zeroize::Zeroizing;

const USAGE: &str = "obscura-server [command]

  serve                 run the server (the default)
  invite <name>         print a code that registers one account, good for 7 days
  accounts              list accounts
  remove-account <id>   delete an account and everything in it
  backup <file>         write an encrypted, consistent copy of the database
  verify <file>         check that a backup is whole and opens with the key
  healthcheck           ask the running server whether it is well

Settings (environment):
  OBSCURA_ORIGIN        the address clients use, such as https://vault.example
  OBSCURA_KEY_FILE      file with the database key: 64 hex digits
  OBSCURA_DB            the database (/data/obscura.db)
  OBSCURA_BACKUP_DIR    write a backup here daily, keeping 14 (off if unset)
  OBSCURA_LISTEN        0.0.0.0:8080
  OBSCURA_BEHIND_PROXY  `true` if a proxy sets X-Real-IP and is the only way in
  OBSCURA_WEB_DIR       offer the web app from this folder (off if empty)";

fn setting(name: &str, default: &str) -> String {
    env::var(name).ok().filter(|v| !v.is_empty()).unwrap_or_else(|| default.into())
}

fn key() -> anyhow::Result<DbKey> {
    let path = env::var("OBSCURA_KEY_FILE").context("OBSCURA_KEY_FILE is not set")?;
    let text = std::fs::read_to_string(&path).with_context(|| format!("reading the key from {path}"))?;
    DbKey::parse(&Zeroizing::new(text))
}

fn open() -> anyhow::Result<Store> {
    Store::open(&PathBuf::from(setting("OBSCURA_DB", "/data/obscura.db")), key()?)
}

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args[..] {
        [] | ["serve"] => serve(),
        ["invite", name] => {
            let code = random_token();
            open()?.invite(&code, name, unix_now())?;
            println!("{code}");
            Ok(())
        }
        ["accounts"] => {
            for (id, label, devices, items) in open()?.accounts()? {
                println!("{id}  {label}  {devices} devices  {items} items");
            }
            Ok(())
        }
        ["remove-account", id] => {
            ensure!(open()?.remove_account(Uuid::parse_str(id)?)?, "there is no account {id}");
            println!("removed");
            Ok(())
        }
        ["backup", file] => open()?.backup_to(Path::new(file)),
        ["verify", file] => {
            println!("good: {} items", verify(Path::new(file), &key()?)?);
            Ok(())
        }
        ["healthcheck"] => healthcheck(),
        ["help" | "--help" | "-h"] => {
            println!("{USAGE}");
            Ok(())
        }
        _ => bail!("{USAGE}"),
    }
}

fn listen() -> anyhow::Result<SocketAddr> {
    setting("OBSCURA_LISTEN", "0.0.0.0:8080").parse().context("OBSCURA_LISTEN")
}

fn healthcheck() -> anyhow::Result<()> {
    let wait = Duration::from_secs(4);
    let mut stream = TcpStream::connect_timeout(&([127, 0, 0, 1], listen()?.port()).into(), wait)?;
    stream.set_read_timeout(Some(wait))?;
    stream.write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")?;
    let mut answer = String::new();
    stream.read_to_string(&mut answer)?;
    ensure!(answer.starts_with("HTTP/1.1 200"), "unhealthy");
    Ok(())
}

#[tokio::main]
async fn serve() -> anyhow::Result<()> {
    tracing_subscriber::fmt().with_ansi(false).init();
    let origin = env::var("OBSCURA_ORIGIN").context("OBSCURA_ORIGIN is not set")?;
    let origin = obscura_core::api::origin(&origin).context("OBSCURA_ORIGIN must be an https address")?;
    let store = Arc::new(Mutex::new(open()?));
    if let Ok(dir) = env::var("OBSCURA_BACKUP_DIR") {
        tokio::spawn(back_up(store.clone(), dir.into()));
    }

    let behind_proxy = setting("OBSCURA_BEHIND_PROXY", "false") == "true";
    let mut app = App::new(store, origin.clone(), behind_proxy);
    let web = setting("OBSCURA_WEB_DIR", "");
    if !web.is_empty() {
        app = app.with_web(Web::load(Path::new(&web))?);
        tracing::info!("offering the web app");
    }
    let app = Arc::new(app);
    let listener = tokio::net::TcpListener::bind(listen()?).await?;
    tracing::info!("serving {origin} on {}", listener.local_addr()?);
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    axum::serve(listener, router(app).into_make_service_with_connect_info::<SocketAddr>())
        .with_graceful_shutdown(async move {
            tokio::select! {
                _ = terminate.recv() => {}
                _ = tokio::signal::ctrl_c() => {}
            }
        })
        .await?;
    Ok(())
}

async fn back_up(store: Arc<Mutex<Store>>, dir: PathBuf) {
    let mut hourly = tokio::time::interval(Duration::from_secs(3600));
    loop {
        hourly.tick().await;
        let (store, dir) = (store.clone(), dir.clone());
        let done = tokio::task::spawn_blocking(move || {
            store.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).daily_backup(&dir)
        });
        match done.await {
            Ok(Ok(Some(path))) => tracing::info!("backed up to {}", path.display()),
            Ok(Ok(None)) => {}
            Ok(Err(e)) => tracing::error!("BACKUP FAILED: {e:#}"),
            Err(e) => tracing::error!("BACKUP FAILED: {e}"),
        }
    }
}
