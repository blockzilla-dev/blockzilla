use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{cell::Cell, rc::Rc};

pub(crate) const RPC_API_KEY_PREFIX: &str = "bz_live_";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DirectCacheVariant {
    Json { lite: bool, include_rewards: bool },
    Binary { include_access: bool },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DirectCacheIdentity {
    pub(crate) path: String,
    pub(crate) query_name: &'static str,
    pub(crate) query_value: &'static str,
}

pub(crate) fn direct_cache_identity(
    generation: &str,
    slot: u64,
    variant: DirectCacheVariant,
) -> DirectCacheIdentity {
    match variant {
        DirectCacheVariant::Json {
            lite,
            include_rewards,
        } => DirectCacheIdentity {
            path: format!(
                "/__blockzilla-cache/v1/{generation}/{}/{slot}.json",
                if lite { "block-lite" } else { "block" },
            ),
            query_name: "rewards",
            query_value: if include_rewards { "1" } else { "0" },
        },
        DirectCacheVariant::Binary { include_access } => DirectCacheIdentity {
            path: format!("/__blockzilla-cache/v1/{generation}/block/{slot}.bin"),
            query_name: "access",
            query_value: if include_access {
                "access"
            } else {
                "no-access"
            },
        },
    }
}

#[derive(Clone, Default)]
pub(crate) struct BackendReadTracker(Rc<Cell<bool>>);

impl BackendReadTracker {
    pub(crate) fn mark(&self) {
        self.0.set(true);
    }

    pub(crate) fn billable_reads(&self) -> u8 {
        u8::from(self.0.get())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BearerKeyError {
    Missing,
    Malformed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum RpcApiKeyStatus {
    Enabled,
    Disabled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct RpcApiKeyRecord {
    pub(crate) key_id: String,
    pub(crate) customer_id: String,
    pub(crate) label: String,
    pub(crate) status: RpcApiKeyStatus,
}

pub(crate) fn public_get_block_enabled(value: Option<&str>) -> bool {
    value == Some("true")
}

impl RpcApiKeyRecord {
    pub(crate) fn anonymous_get_block() -> Self {
        Self {
            // The colon deliberately excludes this request-local identity from
            // the valid stored API-key namespace. Never infer access from IDs.
            key_id: "public:getBlock".into(),
            customer_id: "public".into(),
            label: "Public getBlock".into(),
            status: RpcApiKeyStatus::Enabled,
        }
    }

    pub(crate) fn validate(&self) -> Result<(), &'static str> {
        if !valid_stable_id(&self.key_id) {
            return Err("keyId must be 1-64 ASCII letters, digits, underscores, or hyphens");
        }
        if !valid_stable_id(&self.customer_id) {
            return Err("customerId must be 1-64 ASCII letters, digits, underscores, or hyphens");
        }
        if self.label.is_empty()
            || self.label.len() > 128
            || self.label.chars().any(char::is_control)
        {
            return Err("label must be 1-128 characters without control characters");
        }
        Ok(())
    }

    pub(crate) fn is_enabled(&self) -> bool {
        self.status == RpcApiKeyStatus::Enabled
    }
}

pub(crate) fn parse_bearer_key(header: Option<&str>) -> Result<&str, BearerKeyError> {
    let header = header.ok_or(BearerKeyError::Missing)?;
    let mut parts = header.split_ascii_whitespace();
    let scheme = parts.next().ok_or(BearerKeyError::Malformed)?;
    let key = parts.next().ok_or(BearerKeyError::Malformed)?;
    if !scheme.eq_ignore_ascii_case("bearer") || parts.next().is_some() || !valid_api_key(key) {
        return Err(BearerKeyError::Malformed);
    }
    Ok(key)
}

pub(crate) fn api_key_digest(key: &str) -> String {
    let digest = Sha256::digest(key.as_bytes());
    hex_lower(&digest)
}

fn valid_api_key(key: &str) -> bool {
    let Some(random_part) = key.strip_prefix(RPC_API_KEY_PREFIX) else {
        return false;
    };
    (32..=120).contains(&random_part.len())
        && random_part
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn valid_stable_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}
