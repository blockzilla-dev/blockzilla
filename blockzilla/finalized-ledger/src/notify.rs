//! Pure-Rust Telegram alert notifications for gap recovery failures and fallbacks.
//!
//! Follows Blockzilla's `TELEGRAM_BOT_TOKEN` / `TELEGRAM_CHAT_ID` convention:
//! - Empty credentials skip cleanly.
//! - Network or Telegram API errors are logged with the bot token redacted and
//!   never fail or abort the main drainer loop.

use std::time::Duration;

use anyhow::{Context, Result, bail};
use reqwest::blocking::Client;

pub const TELEGRAM_BOT_TOKEN_ENV: &str = "TELEGRAM_BOT_TOKEN";
pub const TELEGRAM_CHAT_ID_ENV: &str = "TELEGRAM_CHAT_ID";
pub const TELEGRAM_API_BASE_URL_ENV: &str = "TELEGRAM_API_BASE_URL";
const DEFAULT_TELEGRAM_API_BASE_URL: &str = "https://api.telegram.org";
const TELEGRAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const TELEGRAM_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TelegramConfig {
    pub bot_token: String,
    pub chat_id: String,
    pub api_base_url: String,
}

impl TelegramConfig {
    pub fn from_env() -> Self {
        let bot_token = std::env::var(TELEGRAM_BOT_TOKEN_ENV).unwrap_or_default();
        let chat_id = std::env::var(TELEGRAM_CHAT_ID_ENV).unwrap_or_default();
        let api_base_url = std::env::var(TELEGRAM_API_BASE_URL_ENV)
            .ok()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_TELEGRAM_API_BASE_URL.to_owned());
        Self {
            bot_token,
            chat_id,
            api_base_url,
        }
    }

    pub fn is_ready(&self) -> bool {
        !self.bot_token.trim().is_empty() && !self.chat_id.trim().is_empty()
    }
}

/// Redact the Telegram bot token from any diagnostic string before printing.
pub fn redact_token(text: &str, token: &str) -> String {
    let token = token.trim();
    if token.is_empty() {
        text.to_owned()
    } else {
        text.replace(token, "[token]")
    }
}

/// Send a Telegram alert message asynchronously (using `spawn_blocking` so we
/// never block Tokio or drop a blocking client on an async worker thread).
///
/// Returns `true` if Telegram accepted the message, `false` if skipped or failed.
pub async fn send_alert(config: &TelegramConfig, text: String) -> bool {
    if !config.is_ready() {
        eprintln!("telegram: skipped, TELEGRAM_BOT_TOKEN or TELEGRAM_CHAT_ID is empty");
        return false;
    }
    let cfg = config.clone();
    match tokio::task::spawn_blocking(move || send_alert_blocking(&cfg, &text)).await {
        Ok(Ok(())) => true,
        Ok(Err(err)) => {
            eprintln!(
                "telegram: {}",
                redact_token(&format!("{err:#}"), &config.bot_token)
            );
            false
        }
        Err(join_err) => {
            eprintln!("telegram: task join failed: {join_err}");
            false
        }
    }
}

/// Send a Telegram alert synchronously (for non-async CLI paths like `compact-epoch`).
///
/// Returns `true` if Telegram accepted the message, `false` if skipped or failed.
pub fn send_alert_sync(config: &TelegramConfig, text: &str) -> bool {
    if !config.is_ready() {
        eprintln!("telegram: skipped, TELEGRAM_BOT_TOKEN or TELEGRAM_CHAT_ID is empty");
        return false;
    }
    match send_alert_blocking(config, text) {
        Ok(()) => true,
        Err(err) => {
            eprintln!(
                "telegram: {}",
                redact_token(&format!("{err:#}"), &config.bot_token)
            );
            false
        }
    }
}

fn send_alert_blocking(config: &TelegramConfig, text: &str) -> Result<()> {
    let token = config.bot_token.trim();
    let chat_id = config.chat_id.trim();
    let base = config.api_base_url.trim_end_matches('/');
    let url = format!("{base}/bot{token}/sendMessage");
    let client = Client::builder()
        .no_proxy()
        .connect_timeout(TELEGRAM_CONNECT_TIMEOUT)
        .timeout(TELEGRAM_REQUEST_TIMEOUT)
        .build()
        .context("build Telegram HTTP client")?;
    let body = serde_json::json!({
        "chat_id": chat_id,
        "text": text,
    });
    let response = client
        .post(&url)
        .header("content-type", "application/json")
        .body(serde_json::to_vec(&body).context("serialize Telegram payload")?)
        .send()
        .context("send Telegram HTTP POST")?;
    let status = response.status();
    if !status.is_success() {
        let resp_body = response.text().unwrap_or_default();
        bail!("Telegram sendMessage returned HTTP {status}: {resp_body}");
    }
    Ok(())
}
