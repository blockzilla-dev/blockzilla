use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};

pub fn parse_canonical_base64(payload: &str) -> Option<Vec<u8>> {
    let payload = payload.trim();
    if payload.len() < 16 || payload.bytes().any(|byte| byte.is_ascii_whitespace()) {
        return None;
    }

    let bytes = BASE64.decode(payload).ok()?;
    (BASE64.encode(&bytes) == payload).then_some(bytes)
}

pub fn write_base64(bytes: &[u8], out: &mut String) {
    BASE64.encode_string(bytes, out);
}
