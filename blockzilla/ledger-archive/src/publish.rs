//! Send one archived epoch to Cloudflare R2.
//!
//! The process environment supplies `R2_ACCESS_KEY_ID`,
//! `R2_SECRET_ACCESS_KEY`, `R2_ENDPOINT` or `R2_S3_ENDPOINT`, `R2_BUCKET`,
//! and `R2_PREFIX`. The command uploads every file named in
//! `EPOCH_ARCHIVE_FILES` and leaves a remote object in place when its size already
//! matches in legacy mode. A different remote size stops the command. A
//! checked GetBlock publication verifies content and creates its receipt last.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::Read;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use chrono::Utc;
use reqwest::Method;
use reqwest::blocking::{Body, Client, Response};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use sha2::{Digest, Sha256};

use crate::ledger::EPOCH_ARCHIVE_FILES;
use crate::publication::{
    FileStamp, LocalCoverage, LocalObject, READY_FILE, RemoteObject, digest_exact, valid_etag,
};

pub(crate) const R2_ACCESS_KEY_ID_ENV: &str = "R2_ACCESS_KEY_ID";
pub(crate) const R2_SECRET_ACCESS_KEY_ENV: &str = "R2_SECRET_ACCESS_KEY";
pub(crate) const R2_ENDPOINT_ENV: &str = "R2_ENDPOINT";
pub(crate) const R2_S3_ENDPOINT_ENV: &str = "R2_S3_ENDPOINT";
pub(crate) const R2_BUCKET_ENV: &str = "R2_BUCKET";
pub(crate) const R2_PREFIX_ENV: &str = "R2_PREFIX";
pub(crate) const R2_REGION_ENV: &str = "R2_REGION";
const DEFAULT_REGION: &str = "auto";
const PART_SIZE: u64 = 128 * 1024 * 1024;
const PARALLEL_UPLOADS: usize = 16;
const UNSIGNED_PAYLOAD: &str = "UNSIGNED-PAYLOAD";
const PAYLOAD_SHA256: &str = "x-amz-content-sha256";
const OBJECT_SHA256: &str = "x-amz-meta-blockzilla-sha256";
const MAX_RESPONSE_BYTES: u64 = 1024 * 1024;
const ATTEMPTS: u32 = 4;

pub(crate) struct PublishSettings {
    pub(crate) endpoint: String,
    pub(crate) bucket: String,
    pub(crate) prefix: String,
    region: String,
    access_key: String,
    secret_key: String,
}

pub(crate) fn resolve_settings(lookup: &dyn Fn(&str) -> Option<String>) -> Result<PublishSettings> {
    let endpoint = first_present(lookup, &[R2_ENDPOINT_ENV, R2_S3_ENDPOINT_ENV]);
    if endpoint.is_empty() {
        bail!("{R2_ENDPOINT_ENV} is empty");
    }
    validate_endpoint(&endpoint)?;
    let bucket = required(lookup, R2_BUCKET_ENV)?;
    let prefix = required(lookup, R2_PREFIX_ENV)?;
    let region = present_or(lookup, R2_REGION_ENV, DEFAULT_REGION);
    if region != DEFAULT_REGION {
        bail!("R2 region must be auto");
    }
    if bucket.is_empty() || bucket.contains('/') || bucket.chars().any(|value| value < '!') {
        bail!("R2 bucket name is invalid");
    }
    Ok(PublishSettings {
        endpoint: endpoint.trim_end_matches('/').to_string(),
        bucket,
        prefix: normalize_prefix(&prefix)?,
        region,
        access_key: required(lookup, R2_ACCESS_KEY_ID_ENV)?,
        secret_key: required(lookup, R2_SECRET_ACCESS_KEY_ENV)?,
    })
}

pub(crate) fn epoch_folder(prefix: &str, epoch: u64) -> String {
    format!("{prefix}/epoch-{epoch}")
}

#[derive(Debug)]
pub(crate) struct ListPage {
    pub(crate) keys: Vec<String>,
    pub(crate) next: Option<String>,
}

pub(crate) fn parse_list_page(body: &str) -> Result<ListPage> {
    let truncated = xml_elements(body, "IsTruncated");
    let truncated = truncated
        .first()
        .copied()
        .context("list response has no truncation flag")?;
    let next = xml_elements(body, "NextContinuationToken")
        .first()
        .copied()
        .map(xml_unescape);
    let next = match truncated {
        "true" => Some(next.context("truncated list response has no continuation token")?),
        "false" => None,
        other => bail!("list response truncation flag is {other}"),
    };
    if let Some(token) = &next {
        if token.is_empty() {
            bail!("list response continuation token is empty");
        }
    }
    let keys = xml_elements(body, "Key")
        .into_iter()
        .map(xml_unescape)
        .collect();
    Ok(ListPage { keys, next })
}

pub(crate) fn list_prefix(settings: &PublishSettings, prefix: &str) -> Result<Vec<String>> {
    let client = R2Client::new(settings)?;
    client.list_prefix(prefix)
}

pub(crate) fn object_key(prefix: &str, epoch: u64, file_name: &str) -> String {
    format!("{}/{file_name}", epoch_folder(prefix, epoch))
}

pub(crate) fn part_ranges(len: u64, part_size: u64) -> Vec<(u64, u64)> {
    let mut ranges = Vec::new();
    let mut offset = 0;
    while offset < len {
        let size = part_size.min(len - offset);
        ranges.push((offset, size));
        offset += size;
    }
    ranges
}

pub(crate) fn classify_remote(local: u64, remote: Option<u64>) -> RemoteFile {
    match remote {
        Some(size) if size == local => RemoteFile::SameSize,
        Some(remote) => RemoteFile::DifferentSize { remote },
        None => RemoteFile::Missing,
    }
}

pub(crate) enum RemoteFile {
    Missing,
    SameSize,
    DifferentSize { remote: u64 },
}

pub(crate) fn require_epoch_files(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut files = Vec::with_capacity(EPOCH_ARCHIVE_FILES.len());
    for name in EPOCH_ARCHIVE_FILES {
        let path = dir.join(name);
        let metadata = std::fs::symlink_metadata(&path)
            .with_context(|| format!("archive file {} is missing", path.display()))?;
        if !metadata.file_type().is_file() {
            bail!("archive file {} is not a regular file", path.display());
        }
        files.push(path);
    }
    Ok(files)
}

pub(crate) fn upload_epoch(
    settings: &PublishSettings,
    epoch: u64,
    files: &[PathBuf],
    coverage: Option<&LocalCoverage>,
) -> Result<()> {
    let client = R2Client::new(settings)?;
    let mut objects = BTreeMap::new();
    for path in files {
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .context("archive file name is not UTF-8")?;
        let key = object_key(&settings.prefix, epoch, name);
        if let Some(coverage) = coverage {
            let local = coverage
                .objects
                .get(name)
                .context("file missing from checked coverage")?;
            let identity = client.upload_verified_file(path, &key, local)?;
            ensure!(
                objects.insert(name.to_owned(), identity).is_none(),
                "duplicate archive file"
            );
        } else {
            client.upload_file(path, &key)?;
        }
    }
    if let Some(coverage) = coverage {
        let ready = coverage.ready_bytes(&settings.bucket, &settings.prefix, &objects)?;
        for (name, object) in &objects {
            let key = object_key(&settings.prefix, epoch, name);
            let head = client
                .head_identity(&key)?
                .context("archive object disappeared")?;
            ensure!(
                head.length == object.length && head.etag == object.etag,
                "archive object {name} changed before readiness publication"
            );
        }
        client.publish_ready(&object_key(&settings.prefix, epoch, READY_FILE), &ready)?;
        eprintln!("published {READY_FILE} for epoch {epoch}");
    }
    Ok(())
}

pub(crate) fn validate_endpoint(endpoint: &str) -> Result<()> {
    let parsed = url::Url::parse(endpoint).context("R2 endpoint is not a URL")?;
    if parsed.scheme() != "https" || parsed.host_str().is_none() {
        bail!("R2 endpoint must be an absolute HTTPS URL");
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        bail!("R2 endpoint must not contain user information");
    }
    if !matches!(parsed.path(), "" | "/") || parsed.query().is_some() || parsed.fragment().is_some()
    {
        bail!("R2 endpoint must not contain a path, query, or fragment");
    }
    Ok(())
}

pub(crate) fn xml_element<'a>(body: &'a str, tag: &str) -> Option<&'a str> {
    xml_elements(body, tag).into_iter().next()
}

fn xml_elements<'a>(body: &'a str, tag: &str) -> Vec<&'a str> {
    let open = format!("<{tag}");
    let close = format!("</{tag}>");
    let mut values = Vec::new();
    let mut rest = body;
    while let Some(start_tag) = rest.find(&open) {
        let Some(end_of_open) = rest[start_tag..].find('>') else {
            break;
        };
        let after = start_tag + end_of_open + 1;
        let Some(end_rel) = rest[after..].find(&close) else {
            break;
        };
        values.push(rest[after..after + end_rel].trim());
        rest = &rest[after + end_rel + close.len()..];
    }
    values
}

fn xml_unescape(value: &str) -> String {
    let mut text = String::with_capacity(value.len());
    let mut rest = value;
    while let Some(index) = rest.find('&') {
        text.push_str(&rest[..index]);
        rest = &rest[index..];
        let Some(end) = rest.find(';') else {
            text.push_str(rest);
            return text;
        };
        match &rest[..=end] {
            "&amp;" => text.push('&'),
            "&lt;" => text.push('<'),
            "&gt;" => text.push('>'),
            "&quot;" => text.push('"'),
            "&apos;" => text.push('\''),
            entity => text.push_str(entity),
        }
        rest = &rest[end + 1..];
    }
    text.push_str(rest);
    text
}

fn ordered_part_etags(mut parts: Vec<(u32, String)>) -> Vec<(u32, String)> {
    parts.sort_by_key(|(number, _)| *number);
    parts
}

fn run_parallel<T, F>(count: usize, workers: usize, task: F) -> Result<Vec<T>>
where
    T: Send,
    F: Fn(usize) -> Result<T> + Sync,
{
    if count == 0 {
        return Ok(Vec::new());
    }
    let workers = workers.max(1).min(count);
    let next = Mutex::new(0usize);
    let failed = AtomicBool::new(false);
    let results = Mutex::new((0..count).map(|_| None).collect::<Vec<Option<T>>>());
    let error = Mutex::new(None);
    thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                loop {
                    let index = {
                        let mut next = next.lock().expect("part index");
                        if failed.load(Ordering::SeqCst) || *next >= count {
                            break;
                        }
                        let index = *next;
                        *next += 1;
                        index
                    };
                    match task(index) {
                        Ok(value) => results.lock().expect("part results")[index] = Some(value),
                        Err(err) => {
                            failed.store(true, Ordering::SeqCst);
                            let mut saved = error.lock().expect("part error");
                            if saved.is_none() {
                                *saved = Some(err);
                            }
                            break;
                        }
                    }
                }
            });
        }
    });
    if let Some(err) = error.into_inner().expect("part error") {
        return Err(err);
    }
    Ok(results
        .into_inner()
        .expect("part results")
        .into_iter()
        .map(|item| item.expect("part result"))
        .collect())
}

pub(crate) fn complete_multipart_body(parts: &[(u32, &str)]) -> String {
    let mut xml = String::from("<CompleteMultipartUpload>");
    for (number, etag) in parts {
        xml.push_str("<Part><PartNumber>");
        xml.push_str(&number.to_string());
        xml.push_str("</PartNumber><ETag>");
        xml.push_str(&xml_escape(etag));
        xml.push_str("</ETag></Part>");
    }
    xml.push_str("</CompleteMultipartUpload>");
    xml
}

struct RemoteHead {
    length: u64,
    etag: String,
    digest: Option<String>,
}

struct R2Client {
    endpoint: String,
    host: String,
    bucket: String,
    region: String,
    access_key: String,
    secret_key: String,
    client: Client,
}

impl R2Client {
    fn new(settings: &PublishSettings) -> Result<Self> {
        validate_endpoint(&settings.endpoint)?;
        let parsed = url::Url::parse(&settings.endpoint)?;
        let mut host = parsed
            .host_str()
            .context("R2 endpoint has no host")?
            .to_string();
        if host.contains(':') && !host.starts_with('[') {
            host = format!("[{host}]");
        }
        if let Some(port) = parsed.port() {
            host.push(':');
            host.push_str(&port.to_string());
        }
        let client = Client::builder()
            .no_gzip()
            .no_brotli()
            .no_deflate()
            .no_zstd()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(600))
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .build()
            .context("build R2 client")?;
        Ok(Self {
            endpoint: settings.endpoint.clone(),
            host,
            bucket: settings.bucket.clone(),
            region: settings.region.clone(),
            access_key: settings.access_key.clone(),
            secret_key: settings.secret_key.clone(),
            client,
        })
    }

    fn upload_file(&self, path: &Path, key: &str) -> Result<()> {
        let file = File::open(path).with_context(|| format!("open {}", path.display()))?;
        let metadata = file
            .metadata()
            .with_context(|| format!("stat {}", path.display()))?;
        let local = metadata.len();
        let name = path
            .file_name()
            .and_then(|value| value.to_str())
            .unwrap_or(key);
        match classify_remote(local, self.head_len(key)?) {
            RemoteFile::SameSize => {
                eprintln!("{name}: already on CF, {local} bytes");
                return Ok(());
            }
            RemoteFile::DifferentSize { remote } => {
                bail!("{name} on CF has {remote} bytes and the local file has {local} bytes");
            }
            RemoteFile::Missing => {}
        }
        if local == 0 {
            self.put_bytes(key, &[])?;
        } else {
            let upload_id = self.create_multipart(key, None)?;
            if let Err(err) = self.upload_parts(&file, key, &upload_id, local, name, false) {
                if let Err(abort_err) = self.abort_multipart(key, &upload_id) {
                    eprintln!("abort {name}: {abort_err:#}");
                }
                return Err(err);
            }
        }
        let confirmed = self
            .head_len(key)?
            .with_context(|| format!("{name} is missing on CF after upload"))?;
        if confirmed != local {
            bail!(
                "{name} on CF has {confirmed} bytes after upload and the local file has {local} bytes"
            );
        }
        let after = std::fs::symlink_metadata(path)
            .with_context(|| format!("stat {}", path.display()))?
            .len();
        if after != local {
            bail!("{name} changed during upload");
        }
        eprintln!("{name}: sent, {local} bytes");
        Ok(())
    }

    fn upload_verified_file(
        &self,
        path: &Path,
        key: &str,
        local: &LocalObject,
    ) -> Result<RemoteObject> {
        let file = File::open(path).with_context(|| format!("open {}", path.display()))?;
        let stamp = FileStamp::capture(path, &file)?;
        ensure!(
            digest_exact(&file, local.length)? == local.sha256,
            "{} differs from its sealed coverage hash",
            path.display()
        );
        stamp.check(path, &file)?;
        let head = match self.head_identity(key)? {
            Some(head) => head,
            None => {
                if local.length == 0 {
                    let headers = BTreeMap::from([
                        ("if-none-match".to_owned(), "*".to_owned()),
                        (PAYLOAD_SHA256.to_owned(), local.sha256.clone()),
                        (OBJECT_SHA256.to_owned(), local.sha256.clone()),
                    ]);
                    let result = self.request(Method::PUT, key, &BTreeMap::new(), &headers, &[])?;
                    ensure!(
                        result.status == 200 || result.status == 412,
                        "PUT {key} returned HTTP {}",
                        result.status
                    );
                } else {
                    let upload_id = self.create_multipart(key, Some(&local.sha256))?;
                    let name = path
                        .file_name()
                        .and_then(|value| value.to_str())
                        .unwrap_or(key);
                    if let Err(error) =
                        self.upload_parts(&file, key, &upload_id, local.length, name, true)
                    {
                        if let Err(abort_error) = self.abort_multipart(key, &upload_id) {
                            eprintln!("abort {name}: {abort_error:#}");
                        }
                        return Err(error);
                    }
                }
                self.head_identity(key)?
                    .context("verified object is missing after upload")?
            }
        };
        ensure!(
            head.length == local.length,
            "remote {key} length differs from checked archive"
        );
        match &head.digest {
            Some(digest) => ensure!(
                digest == &local.sha256,
                "remote {key} coverage digest differs"
            ),
            None => {
                // Legacy objects have no checked uploader metadata. A matching
                // size alone cannot authorize cleanup. Hash the existing bytes
                // against the pinned ETag without saving another block copy.
                self.verify_existing_object(key, &head, &local.sha256)?;
            }
        }
        stamp.check(path, &file)?;
        Ok(RemoteObject {
            length: head.length,
            etag: head.etag,
            sha256: local.sha256.clone(),
        })
    }

    fn head_identity(&self, key: &str) -> Result<Option<RemoteHead>> {
        let response = self.request(Method::HEAD, key, &BTreeMap::new(), &BTreeMap::new(), &[])?;
        if response.status == 404 {
            return Ok(None);
        }
        ensure!(
            response.status == 200,
            "HEAD {key} returned HTTP {}",
            response.status
        );
        let etag = header_value(&response.headers, "etag", "HEAD")?;
        ensure!(
            valid_etag(etag),
            "HEAD {key} returned an invalid strong ETag"
        );
        let digest = if response.headers.contains_key(OBJECT_SHA256) {
            Some(header_value(&response.headers, OBJECT_SHA256, "HEAD")?.to_owned())
        } else {
            None
        };
        Ok(Some(RemoteHead {
            length: content_length(&response.headers, "HEAD")?,
            etag: etag.to_owned(),
            digest,
        }))
    }

    fn verify_existing_object(&self, key: &str, head: &RemoteHead, sha256: &str) -> Result<()> {
        let headers = BTreeMap::from([("if-match".to_owned(), head.etag.clone())]);
        let response = self.send_request(Method::GET, key, &BTreeMap::new(), &headers, &[])?;
        ensure!(
            response.status().as_u16() == 200,
            "GET {key} returned HTTP {}",
            response.status()
        );
        ensure!(
            content_length(response.headers(), "GET")? == head.length
                && header_value(response.headers(), "etag", "GET")? == head.etag
                && digest_exact(response, head.length)? == sha256,
            "existing object {key} differs from the checked archive"
        );
        Ok(())
    }

    fn publish_ready(&self, key: &str, ready: &[u8]) -> Result<()> {
        let headers = BTreeMap::from([
            ("content-type".to_owned(), "application/json".to_owned()),
            ("if-none-match".to_owned(), "*".to_owned()),
            (
                PAYLOAD_SHA256.to_owned(),
                hex::encode(Sha256::digest(ready)),
            ),
        ]);
        let response = self.request(Method::PUT, key, &BTreeMap::new(), &headers, ready)?;
        ensure!(
            matches!(response.status, 200 | 412),
            "PUT {key} returned HTTP {}",
            response.status
        );
        let existing = self.request(Method::GET, key, &BTreeMap::new(), &BTreeMap::new(), &[])?;
        ensure!(
            existing.status == 200 && existing.body == ready,
            "readiness receipt {key} exists with different contents or could not be verified"
        );
        Ok(())
    }

    fn upload_parts(
        &self,
        file: &File,
        key: &str,
        upload_id: &str,
        local: u64,
        name: &str,
        verify: bool,
    ) -> Result<()> {
        let ranges = part_ranges(local, PART_SIZE);
        let total = ranges.len();
        let etags = run_parallel(total, PARALLEL_UPLOADS, |index| {
            let (offset, size) = ranges[index];
            let part_number = u32::try_from(index + 1).context("part number overflows")?;
            eprintln!("{name}: part {part_number}/{total}");
            let bytes = read_range(file, offset, size)?;
            let etag = self.upload_part(key, upload_id, part_number, &bytes, verify)?;
            Ok((part_number, etag))
        })?;
        let etags = ordered_part_etags(etags);
        let borrowed = etags
            .iter()
            .map(|(number, etag)| (*number, etag.as_str()))
            .collect::<Vec<_>>();
        self.complete_multipart(key, upload_id, &borrowed, verify)
    }

    fn list_prefix(&self, prefix: &str) -> Result<Vec<String>> {
        let mut keys = Vec::new();
        let mut token: Option<String> = None;
        for _ in 0..100 {
            let mut params = BTreeMap::from([
                ("list-type".to_string(), "2".to_string()),
                ("max-keys".to_string(), "200".to_string()),
                ("prefix".to_string(), prefix.to_string()),
            ]);
            if let Some(token) = &token {
                params.insert("continuation-token".to_string(), token.clone());
            }
            let response = self.request(Method::GET, "", &params, &BTreeMap::new(), &[])?;
            if response.status != 200 {
                bail!("list {prefix} returned HTTP {}", response.status);
            }
            let body = String::from_utf8(response.body).context("list response is not UTF-8")?;
            let page = parse_list_page(&body)?;
            keys.extend(page.keys);
            match page.next {
                Some(next) => token = Some(next),
                None => return Ok(keys),
            }
        }
        bail!("list {prefix} did not finish within 100 pages");
    }

    fn head_len(&self, key: &str) -> Result<Option<u64>> {
        let response = self.request(Method::HEAD, key, &BTreeMap::new(), &BTreeMap::new(), &[])?;
        if response.status == 404 {
            return Ok(None);
        }
        if response.status != 200 {
            bail!("HEAD {key} returned HTTP {}", response.status);
        }
        Ok(Some(content_length(&response.headers, "HEAD")?))
    }

    fn put_bytes(&self, key: &str, bytes: &[u8]) -> Result<()> {
        let headers = BTreeMap::from([(
            "content-type".to_string(),
            "application/octet-stream".to_string(),
        )]);
        let response = self.request(Method::PUT, key, &BTreeMap::new(), &headers, bytes)?;
        if response.status != 200 {
            bail!("PUT {key} returned HTTP {}", response.status);
        }
        Ok(())
    }

    fn create_multipart(&self, key: &str, sha256: Option<&str>) -> Result<String> {
        let params = BTreeMap::from([("uploads".to_string(), String::new())]);
        let mut headers =
            BTreeMap::from([("content-type".to_string(), "application/xml".to_string())]);
        if let Some(sha256) = sha256 {
            headers.insert(OBJECT_SHA256.to_owned(), sha256.to_owned());
        }
        let response = self.request(Method::POST, key, &params, &headers, &[])?;
        if response.status != 200 {
            bail!("create multipart {key} returned HTTP {}", response.status);
        }
        let body = String::from_utf8(response.body).context("multipart response is not UTF-8")?;
        xml_element(&body, "UploadId")
            .filter(|value| !value.is_empty())
            .map(str::to_string)
            .context("multipart response has no upload id")
    }

    fn upload_part(
        &self,
        key: &str,
        upload_id: &str,
        part_number: u32,
        bytes: &[u8],
        verify: bool,
    ) -> Result<String> {
        let params = BTreeMap::from([
            ("partNumber".to_string(), part_number.to_string()),
            ("uploadId".to_string(), upload_id.to_string()),
        ]);
        let mut headers = BTreeMap::from([(
            "content-type".to_string(),
            "application/octet-stream".to_string(),
        )]);
        if verify {
            headers.insert(
                PAYLOAD_SHA256.to_owned(),
                hex::encode(Sha256::digest(bytes)),
            );
        }
        let response = self.request(Method::PUT, key, &params, &headers, bytes)?;
        if response.status != 200 {
            bail!(
                "upload part {part_number} of {key} returned HTTP {}",
                response.status
            );
        }
        let etag = header_value(&response.headers, "etag", "upload part")?;
        Ok(quote_etag(etag))
    }

    fn complete_multipart(
        &self,
        key: &str,
        upload_id: &str,
        parts: &[(u32, &str)],
        verify: bool,
    ) -> Result<()> {
        let params = BTreeMap::from([("uploadId".to_string(), upload_id.to_string())]);
        let mut headers =
            BTreeMap::from([("content-type".to_string(), "application/xml".to_string())]);
        let body = complete_multipart_body(parts);
        if verify {
            headers.insert("if-none-match".to_owned(), "*".to_owned());
            headers.insert(
                PAYLOAD_SHA256.to_owned(),
                hex::encode(Sha256::digest(body.as_bytes())),
            );
        }
        let response = self.request(Method::POST, key, &params, &headers, body.as_bytes())?;
        if response.status != 200 {
            bail!("complete multipart {key} returned HTTP {}", response.status);
        }
        Ok(())
    }

    fn abort_multipart(&self, key: &str, upload_id: &str) -> Result<()> {
        let params = BTreeMap::from([("uploadId".to_string(), upload_id.to_string())]);
        let response = self.request(Method::DELETE, key, &params, &BTreeMap::new(), &[])?;
        if response.status != 204 && response.status != 200 {
            bail!("abort multipart {key} returned HTTP {}", response.status);
        }
        Ok(())
    }

    fn request(
        &self,
        method: Method,
        key: &str,
        params: &BTreeMap<String, String>,
        headers: &BTreeMap<String, String>,
        body: &[u8],
    ) -> Result<HttpResult> {
        let mut last = None;
        for attempt in 1..=ATTEMPTS {
            match self.request_once(method.clone(), key, params, headers, body) {
                Ok(response) => return Ok(response),
                Err(err) if attempt < ATTEMPTS && retryable(&err) => {
                    eprintln!("retry {attempt}/{ATTEMPTS} for {key}");
                    last = Some(err);
                    thread::sleep(Duration::from_secs(u64::from(attempt)));
                }
                Err(err) => return Err(err),
            }
        }
        Err(last.unwrap_or_else(|| anyhow::anyhow!("R2 request failed")))
    }

    fn request_once(
        &self,
        method: Method,
        key: &str,
        params: &BTreeMap<String, String>,
        headers: &BTreeMap<String, String>,
        body: &[u8],
    ) -> Result<HttpResult> {
        let response = self.send_request(method.clone(), key, params, headers, body)?;
        let status = response.status().as_u16();
        let headers = response.headers().clone();
        let mut bytes = Vec::new();
        response
            .take(MAX_RESPONSE_BYTES + 1)
            .read_to_end(&mut bytes)
            .with_context(|| format!("read {method} {key} response"))?;
        if bytes.len() as u64 > MAX_RESPONSE_BYTES {
            bail!("{method} {key} response is too large");
        }
        Ok(HttpResult {
            status,
            headers,
            body: bytes,
        })
    }

    fn send_request(
        &self,
        method: Method,
        key: &str,
        params: &BTreeMap<String, String>,
        headers: &BTreeMap<String, String>,
        body: &[u8],
    ) -> Result<Response> {
        let now = Utc::now();
        let date = now.format("%Y%m%d").to_string();
        let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
        let canonical_uri = format!(
            "/{}/{}",
            uri_encode(&self.bucket, false),
            uri_encode(key.trim_start_matches('/'), true)
        );
        let canonical_query = params
            .iter()
            .map(|(name, value)| {
                format!("{}={}", uri_encode(name, false), uri_encode(value, false))
            })
            .collect::<Vec<_>>()
            .join("&");
        let mut signed = BTreeMap::from([
            ("host".to_string(), self.host.clone()),
            (PAYLOAD_SHA256.to_string(), UNSIGNED_PAYLOAD.to_string()),
            ("x-amz-date".to_string(), amz_date.clone()),
        ]);
        for (name, value) in headers {
            signed.insert(name.clone(), value.trim().to_string());
        }
        let canonical_headers = signed
            .iter()
            .map(|(name, value)| format!("{name}:{}\n", value.trim()))
            .collect::<String>();
        let signed_names = signed.keys().cloned().collect::<Vec<_>>().join(";");
        let payload_hash = &signed[PAYLOAD_SHA256];
        let canonical_request = format!(
            "{}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_names}\n{payload_hash}",
            method.as_str()
        );
        let scope = format!("{date}/{}/s3/aws4_request", self.region);
        let string_to_sign = format!(
            "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
            hex::encode(Sha256::digest(canonical_request.as_bytes()))
        );
        let signature = hex::encode(hmac_sha256(
            &signing_key(&self.secret_key, &date, &self.region),
            string_to_sign.as_bytes(),
        ));
        let authorization = format!(
            "AWS4-HMAC-SHA256 Credential={}/{scope},SignedHeaders={signed_names},Signature={signature}",
            self.access_key
        );
        let mut url = format!("{}{}", self.endpoint, canonical_uri);
        if !canonical_query.is_empty() {
            url.push('?');
            url.push_str(&canonical_query);
        }
        let mut request = self
            .client
            .request(method.clone(), &url)
            .body(Body::from(body.to_vec()));
        for (name, value) in &signed {
            request = request.header(
                HeaderName::from_bytes(name.as_bytes()).context("invalid R2 header name")?,
                HeaderValue::from_str(value).context("invalid R2 header value")?,
            );
        }
        request = request.header("authorization", authorization);
        let response = request.send().with_context(|| format!("{method} {key}"))?;
        let status = response.status().as_u16();
        if status >= 500 || status == 429 {
            bail!("{method} {key} returned HTTP {status}");
        }
        Ok(response)
    }
}

struct HttpResult {
    status: u16,
    headers: HeaderMap,
    body: Vec<u8>,
}

fn present_or(lookup: &dyn Fn(&str) -> Option<String>, key: &str, fallback: &str) -> String {
    let value = first_present(lookup, &[key]);
    if value.is_empty() {
        fallback.to_string()
    } else {
        value
    }
}

fn first_present(lookup: &dyn Fn(&str) -> Option<String>, keys: &[&str]) -> String {
    for key in keys {
        if let Some(value) = lookup(key)
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
        {
            return value;
        }
    }
    String::new()
}

fn required(lookup: &dyn Fn(&str) -> Option<String>, key: &str) -> Result<String> {
    match lookup(key)
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
    {
        Some(value) => Ok(value),
        None => bail!("{key} is empty"),
    }
}

fn normalize_prefix(prefix: &str) -> Result<String> {
    let prefix = prefix.trim().trim_matches('/');
    if prefix.is_empty()
        || prefix
            .split('/')
            .any(|part| part.is_empty() || part == "." || part == "..")
    {
        bail!("R2 prefix is invalid");
    }
    Ok(prefix.to_string())
}

fn content_length(headers: &HeaderMap, operation: &str) -> Result<u64> {
    let text = header_value(headers, "content-length", operation)?;
    if text.is_empty() || text.len() > 20 || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        bail!("{operation} returned an invalid content length");
    }
    text.parse()
        .context(format!("{operation} returned an invalid content length"))
}

fn header_value<'a>(headers: &'a HeaderMap, name: &str, operation: &str) -> Result<&'a str> {
    let header_name = HeaderName::from_bytes(name.as_bytes())
        .with_context(|| format!("{operation} requested an invalid header"))?;
    let mut values = headers.get_all(&header_name).iter();
    let value = values
        .next()
        .with_context(|| format!("{operation} is missing {name}"))?;
    if values.next().is_some() {
        bail!("{operation} returned multiple {name} values");
    }
    value
        .to_str()
        .with_context(|| format!("{operation} returned an invalid {name}"))
}

fn quote_etag(etag: &str) -> String {
    if etag.starts_with('"') && etag.ends_with('"') {
        etag.to_string()
    } else {
        format!("\"{etag}\"")
    }
}

fn xml_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn read_range(file: &File, mut offset: u64, len: u64) -> Result<Vec<u8>> {
    let len = usize::try_from(len).context("part is too large")?;
    let mut bytes = vec![0u8; len];
    let mut filled = 0;
    while filled < len {
        let count = file
            .read_at(&mut bytes[filled..], offset)
            .context("read archive part")?;
        if count == 0 {
            bail!("archive part ended early");
        }
        filled += count;
        offset += count as u64;
    }
    Ok(bytes)
}

fn retryable(err: &anyhow::Error) -> bool {
    let text = format!("{err:#}");
    text.contains("HTTP 429")
        || text.contains("HTTP 500")
        || text.contains("HTTP 502")
        || text.contains("HTTP 503")
        || text.contains("HTTP 504")
        || text.contains("error sending request")
        || text.contains("operation timed out")
}

fn uri_encode(value: &str, preserve_slash: bool) -> String {
    let mut encoded = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric()
            || matches!(byte, b'-' | b'_' | b'.' | b'~')
            || (preserve_slash && byte == b'/')
        {
            encoded.push(byte as char);
        } else {
            encoded.push('%');
            encoded.push(char::from(b"0123456789ABCDEF"[(byte >> 4) as usize]));
            encoded.push(char::from(b"0123456789ABCDEF"[(byte & 0xf) as usize]));
        }
    }
    encoded
}

fn signing_key(secret: &str, date: &str, region: &str) -> [u8; 32] {
    let date_key = hmac_sha256(format!("AWS4{secret}").as_bytes(), date.as_bytes());
    let region_key = hmac_sha256(&date_key, region.as_bytes());
    let service_key = hmac_sha256(&region_key, b"s3");
    hmac_sha256(&service_key, b"aws4_request")
}

fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut key_block = [0u8; 64];
    if key.len() > key_block.len() {
        key_block[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut inner_pad = [0x36u8; 64];
    let mut outer_pad = [0x5cu8; 64];
    for index in 0..64 {
        inner_pad[index] ^= key_block[index];
        outer_pad[index] ^= key_block[index];
    }
    let mut inner = Sha256::new();
    inner.update(inner_pad);
    inner.update(message);
    let inner_hash = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(outer_pad);
    outer.update(inner_hash);
    outer.finalize().into()
}

#[cfg(test)]
mod list_tests {
    use super::parse_list_page;

    #[test]
    fn list_page_reads_keys_and_stops_when_complete() {
        let page = parse_list_page(
            "<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>compact/epoch-1/a &amp; b</Key></Contents></ListBucketResult>",
        )
        .unwrap();
        assert_eq!(page.keys, vec!["compact/epoch-1/a & b".to_string()]);
        assert!(page.next.is_none());
    }

    #[test]
    fn list_page_requires_a_continuation_token_when_truncated() {
        let error =
            parse_list_page("<ListBucketResult><IsTruncated>true</IsTruncated></ListBucketResult>")
                .unwrap_err();
        assert!(error.to_string().contains("continuation token"));
    }
}
