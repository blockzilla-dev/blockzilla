//! One Telegram line after a published epoch.
//!
//! `TELEGRAM_BOT_TOKEN` and `TELEGRAM_CHAT_ID` come from the process
//! environment. An empty value sends nothing. A Telegram failure still
//! returns success.

use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use anyhow::{Context, Result};

pub(crate) const TELEGRAM_BOT_TOKEN_ENV: &str = "TELEGRAM_BOT_TOKEN";
pub(crate) const TELEGRAM_CHAT_ID_ENV: &str = "TELEGRAM_CHAT_ID";

const CURL_ARGS: &[&str] = &["--config", "-"];

pub(crate) fn telegram_from_env() -> (String, String) {
    (
        std::env::var(TELEGRAM_BOT_TOKEN_ENV).unwrap_or_default(),
        std::env::var(TELEGRAM_CHAT_ID_ENV).unwrap_or_default(),
    )
}

pub(crate) fn notify_published_epoch(epoch: u64, output: &Path) -> Result<()> {
    let (bot_token, chat_id) = telegram_from_env();
    let token = bot_token.trim();
    let chat = chat_id.trim();
    if !credentials_ready(token, chat) {
        eprintln!("telegram: skipped, bot token or chat id is empty");
        return Ok(());
    }
    let size = match directory_size(output) {
        Ok(bytes) => format_size(bytes),
        Err(err) => {
            eprintln!("telegram: directory size: {err:#}");
            "unknown".to_string()
        }
    };
    let text = published_line(epoch, &size);
    if let Err(err) = send_telegram(token, chat, &text) {
        eprintln!("telegram: {}", redact(&format!("{err:#}"), token));
    }
    Ok(())
}

pub(crate) fn credentials_ready(bot_token: &str, chat_id: &str) -> bool {
    !bot_token.trim().is_empty() && !chat_id.trim().is_empty()
}

pub(crate) fn published_line(epoch: u64, size: &str) -> String {
    format!("✅ epoch {epoch} archived, size {size}")
}

pub(crate) fn sent_to_cf_line(epoch: u64, size: &str) -> String {
    format!("✅ epoch {epoch} sent to CF, size {size}")
}

pub(crate) fn notify_sent_to_cf(epoch: u64, output: &Path) -> Result<()> {
    let (bot_token, chat_id) = telegram_from_env();
    let token = bot_token.trim();
    let chat = chat_id.trim();
    if !credentials_ready(token, chat) {
        eprintln!("telegram: skipped, bot token or chat id is empty");
        return Ok(());
    }
    let size = match directory_size(output) {
        Ok(bytes) => format_size(bytes),
        Err(err) => {
            eprintln!("telegram: directory size: {err:#}");
            "unknown".to_string()
        }
    };
    let text = sent_to_cf_line(epoch, &size);
    if let Err(err) = send_telegram(token, chat, &text) {
        eprintln!("telegram: {}", redact(&format!("{err:#}"), token));
    }
    Ok(())
}

pub(crate) fn directory_size(path: &Path) -> Result<u64> {
    let mut total = 0u64;
    for entry in std::fs::read_dir(path).with_context(|| format!("read {}", path.display()))? {
        let entry = entry?;
        let meta = entry.metadata()?;
        if meta.is_file() {
            total = total.saturating_add(meta.len());
        }
    }
    Ok(total)
}

pub(crate) fn format_size(bytes: u64) -> String {
    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * 1024;
    const GIB: u64 = 1024 * 1024 * 1024;
    if bytes >= GIB {
        format!("{:.1} GiB", bytes as f64 / GIB as f64)
    } else if bytes >= MIB {
        format!("{:.1} MiB", bytes as f64 / MIB as f64)
    } else if bytes >= KIB {
        format!("{:.1} KiB", bytes as f64 / KIB as f64)
    } else {
        format!("{bytes} B")
    }
}

fn send_telegram(bot_token: &str, chat_id: &str, text: &str) -> Result<()> {
    let config = curl_config(bot_token, chat_id, text);
    let mut child = Command::new("curl")
        .args(CURL_ARGS)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .context("start curl")?;
    child
        .stdin
        .take()
        .context("curl stdin")?
        .write_all(config.as_bytes())
        .context("write curl config")?;
    let output = child.wait_with_output().context("wait for curl")?;
    if !output.status.success() {
        let err = String::from_utf8_lossy(&output.stderr);
        anyhow::bail!("curl status {}: {}", output.status, err.trim());
    }
    Ok(())
}

pub(crate) fn curl_config(bot_token: &str, chat_id: &str, text: &str) -> String {
    format!(
        "\
silent
show-error
fail
connect-timeout = 5
max-time = 15
request = \"POST\"
data-urlencode = \"chat_id={chat}\"
data-urlencode = \"text={text}\"
url = \"https://api.telegram.org/bot{token}/sendMessage\"
",
        chat = curl_quote(chat_id),
        text = curl_quote(text),
        token = curl_quote(bot_token),
    )
}

fn curl_quote(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"")
}

pub(crate) fn redact(text: &str, token: &str) -> String {
    let token = token.trim();
    if token.is_empty() {
        text.to_string()
    } else {
        text.replace(token, "[token]")
    }
}
