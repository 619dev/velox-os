#![forbid(unsafe_code)]
mod store;
// The default verifier is read-only. Only --service manages the data volume.
use ed25519_dalek::{Signature, VerifyingKey};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    fs::File,
    io::{Cursor, Read},
    sync::LazyLock,
};
type Check<T> = Result<T, &'static str>;
const M: usize = 1 << 20;
const BAD: &str = "BAD_CONTAINER";
const INVALID: &str = "BAD_MANIFEST";
const LIMIT: &str = "LIMIT_EXCEEDED";
const MISS: &str = "RESOURCE_MISMATCH";
const TRUST: &str = "UNTRUSTED_SIGNER";
const SIG: &str = "BAD_SIGNATURE";
const MAN: &str = "manifest.json";
const SIGN: &str = "signature.ed25519";
fn ensure(ok: bool, code: &'static str) -> Check<()> {
    if ok { Ok(()) } else { Err(code) }
}
fn digest(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}
fn hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn path(s: &str) -> bool {
    s.starts_with("app/")
        && s.len() <= 240
        && s.split('/').count() <= 16
        && s.split('/').all(|v| {
            (1..=64).contains(&v.len())
                && !matches!(v, "." | "..")
                && v.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        })
}
fn media(s: &str) -> Option<&'static str> {
    Some(match s.rsplit_once('.')?.1 {
        "html" => "text/html",
        "css" => "text/css",
        "js" | "mjs" => "text/javascript",
        "json" => "application/json",
        "wasm" => "application/wasm",
        "wav" => "audio/wav",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "webp" => "image/webp",
        "woff2" => "font/woff2",
        _ => return None,
    })
}
fn unique<'a>(paths: impl Iterator<Item = &'a str>) -> Check<()> {
    let mut names = BTreeSet::new();
    for p in paths {
        ensure(names.insert(p.to_ascii_lowercase()), BAD)?;
    }
    for p in &names {
        for (i, _) in p.match_indices('/') {
            ensure(!names.contains(&p[..i]), BAD)?;
        }
    }
    Ok(())
}

struct Entry<'a> {
    bytes: &'a [u8],
    size: usize,
    crc: u32,
    method: usize,
}
impl Entry<'_> {
    fn output(&self, limit: usize) -> Check<Vec<u8>> {
        let mut out = Vec::with_capacity(self.size);
        if self.method == 8 {
            let mut z = flate2::Decompress::new(false);
            // One byte beyond the remaining budget is sufficient to distinguish overflow.
            let mut block = [0u8; 32768];
            loop {
                let before = z.total_out();
                let pos = z.total_in() as usize;
                let n = block.len().min(limit - out.len() + 1);
                let status = z
                    .decompress(
                        &self.bytes[pos..],
                        &mut block[..n],
                        flate2::FlushDecompress::None,
                    )
                    .map_err(|_| BAD)?;
                let written = (z.total_out() - before) as usize;
                ensure(written + out.len() <= limit, LIMIT)?;
                out.extend_from_slice(&block[..written]);
                if status == flate2::Status::StreamEnd {
                    break;
                }
                ensure(written > 0 || z.total_in() as usize > pos, BAD)?;
            }
            ensure(z.total_in() as usize == self.bytes.len(), BAD)?;
        } else {
            ensure(self.bytes.len() <= limit, LIMIT)?;
            out.extend_from_slice(self.bytes);
        }
        ensure(
            out.len() == self.size && crc32fast::hash(&out) == self.crc,
            BAD,
        )?;
        Ok(out)
    }
}
fn word(b: &[u8], i: usize) -> usize {
    u16::from_le_bytes([b[i], b[i + 1]]) as usize
}
fn long(b: &[u8], i: usize) -> usize {
    word(b, i) | (word(b, i + 2) << 16)
}
fn directory(data: &[u8]) -> Check<BTreeMap<&str, Entry<'_>>> {
    ensure(data.len() <= 128 * M, LIMIT)?;
    let end = data.len().checked_sub(22).ok_or(BAD)?;
    let footer = &data[end..];
    let count = word(footer, 10);
    let offset = long(footer, 16);
    ensure(
        &footer[..4] == b"PK\x05\x06"
            && long(footer, 4) == 0
            && word(footer, 8) == count
            && word(footer, 20) == 0
            && offset + long(footer, 12) == end,
        BAD,
    )?;
    ensure(count <= 4096, LIMIT)?;
    let mut entries = BTreeMap::new();
    let mut spans = Vec::new();
    let mut cursor = offset;
    let mut total = 0;
    for _ in 0..count {
        let c = data.get(cursor..cursor + 46).ok_or(BAD)?;
        let len = word(c, 28);
        let attr = long(c, 38);
        let method = word(c, 10);
        let packed = long(c, 20);
        let size = long(c, 24);
        let start = long(c, 42);
        ensure(
            &c[..4] == b"PK\x01\x02"
                && word(c, 6) <= 20
                && matches!(word(c, 8), 0 | 2048)
                && matches!(method, 0 | 8)
                && long(c, 30) == 0
                && word(c, 34) == 0
                && attr & 0x18 == 0
                && matches!(attr >> 28, 0 | 8)
                && (1..=240).contains(&len),
            BAD,
        )?;
        cursor += 46;
        let name = data.get(cursor..cursor + len).ok_or(BAD)?;
        cursor += len;
        let local = data.get(start..start + 30 + len).ok_or(BAD)?;
        ensure(
            &local[..4] == b"PK\x03\x04"
                && local[4..28] == c[6..30]
                && word(local, 28) == 0
                && &local[30..] == name,
            BAD,
        )?;
        let key = std::str::from_utf8(name).map_err(|_| BAD)?;
        let at = start + local.len();
        ensure(
            at + packed <= offset && (method != 0 || packed == size),
            BAD,
        )?;
        if matches!(key, MAN | SIGN) {
            ensure(method == 0, BAD)?;
            ensure(size <= M, LIMIT)?
        } else {
            ensure(path(key), BAD)?;
            total += size;
            ensure(size <= 32 * M && total <= 256 * M, LIMIT)?
        }
        spans.push((start, at + packed));
        ensure(
            entries
                .insert(
                    key,
                    Entry {
                        bytes: &data[at..at + packed],
                        size,
                        crc: long(c, 16) as u32,
                        method,
                    },
                )
                .is_none(),
            BAD,
        )?;
    }
    ensure(
        cursor == end && entries.contains_key(MAN) && entries.contains_key(SIGN),
        BAD,
    )?;
    spans.sort_unstable();
    let mut next = 0;
    for (a, b) in spans {
        ensure(a == next, BAD)?;
        next = b;
    }
    ensure(next == offset, BAD)?;
    unique(entries.keys().copied())?;
    Ok(entries)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Resource {
    path: String,
    size: usize,
    sha256: String,
    media_type: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Manifest {
    format_version: u32,
    app_id: String,
    name: String,
    version_code: u32,
    version_name: String,
    min_api: u32,
    target_api: u32,
    signer_id: String,
    entry: String,
    icon: String,
    permissions: Vec<String>,
    origins: Vec<String>,
    resources: Vec<Resource>,
}
fn display(s: &str, n: usize) -> bool {
    (1..=n).contains(&s.chars().count())
        && s.trim() == s
        && !s
            .chars()
            .any(|c| c.is_control() || matches!(c,'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}'))
}
impl Manifest {
    fn parse(raw: &[u8]) -> Check<Self> {
        // Typed structs reject duplicate, missing, unknown and null fields.
        // No recursive field exists in format 1.
        let m: Self = serde_json::from_slice(raw).map_err(|_| INVALID)?;
        // Serde also accepts positional structs. VAPP requires JSON objects.
        let shape: serde_json::Value = serde_json::from_slice(raw).map_err(|_| INVALID)?;
        ensure(
            shape
                .get("resources")
                .and_then(|v| v.as_array())
                .is_some_and(|rows| rows.iter().all(|v| v.is_object())),
            INVALID,
        )?;
        ensure(
            m.format_version == 1
                && (1..=2147483647).contains(&m.version_code)
                && m.min_api > 0
                && m.target_api > 0,
            INVALID,
        )?;
        ensure(
            m.min_api == m.target_api && matches!(m.target_api, 1 | 2),
            "UNSUPPORTED_API",
        )?;
        let id = &m.app_id;
        ensure(
            (3..=128).contains(&id.len())
                && id.contains('.')
                && id.split('.').all(|p| {
                    p.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
                        && p.bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
                }),
            INVALID,
        )?;
        ensure(
            display(&m.name, 48)
                && display(&m.version_name, 32)
                && hex(&m.signer_id)
                && m.origins.len() <= 1
                && (m.permissions.iter().any(|v| v == "network.request") == !m.origins.is_empty())
                && m.origins.iter().all(|o| {
                    o == "https://velox.test:8443"
                        || (o.len() <= 52
                            && o.strip_prefix("https://").is_some_and(|h| {
                                h.contains('.')
                                    && h.split('.').all(|l| {
                                        !l.is_empty()
                                            && l.bytes().all(|b| {
                                                b.is_ascii_lowercase() || b.is_ascii_digit()
                                            })
                                    })
                            }))
                }),
            INVALID,
        )?;
        let mut seen = BTreeSet::new();
        for p in &m.permissions {
            ensure(
                ((m.target_api == 2
                    && matches!(
                        p.as_str(),
                        "audio.playback" | "network.observe" | "network.request"
                    ))
                    || matches!(
                        p.as_str(),
                        "files.pick" | "camera.capture" | "battery.read" | "sensors.accelerometer"
                    ))
                    && seen.insert(p),
                INVALID,
            )?;
        }
        ensure(
            path(&m.entry)
                && m.entry.ends_with(".html")
                && path(&m.icon)
                && m.icon.ends_with(".png")
                && m.resources.len() >= 2,
            INVALID,
        )?;
        ensure(m.resources.len() <= 4094, LIMIT)?;
        let mut last = "";
        let mut total = 0;
        for r in &m.resources {
            ensure(
                path(&r.path)
                    && r.path.as_str() > last
                    && hex(&r.sha256)
                    && media(&r.path) == Some(r.media_type.as_str()),
                INVALID,
            )?;
            if r.media_type == "audio/wav" {
                ensure(
                    m.permissions.iter().any(|v| v == "audio.playback")
                        && (46..=192044).contains(&r.size),
                    INVALID,
                )?
            }
            ensure(r.size <= 32 * M, LIMIT)?;
            total += r.size;
            ensure(total <= 256 * M, LIMIT)?;
            last = &r.path;
        }
        unique(m.resources.iter().map(|r| r.path.as_str()))?;
        for k in [&m.entry, &m.icon] {
            ensure(m.resources.iter().any(|r| r.path == *k), MISS)?;
        }
        Ok(m)
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Key {
    public: String,
    purpose: String,
    apps: Vec<String>,
    revoked: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Binding {
    signer_id: String,
    version_code: u32,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    keys: Vec<Key>,
    #[serde(deserialize_with = "bindings")]
    installed: BTreeMap<String, Binding>,
}
fn bindings<'de, D: serde::Deserializer<'de>>(d: D) -> Result<BTreeMap<String, Binding>, D::Error> {
    struct Unique;
    impl<'de> serde::de::Visitor<'de> for Unique {
        type Value = BTreeMap<String, Binding>;
        fn expecting(&self, fmt: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            fmt.write_str("unique app bindings")
        }
        fn visit_map<A: serde::de::MapAccess<'de>>(
            self,
            mut map: A,
        ) -> Result<Self::Value, A::Error> {
            let mut result = BTreeMap::new();
            while let Some((name, binding)) = map.next_entry()? {
                if result.insert(name, binding).is_some() {
                    return Err(serde::de::Error::custom("duplicate binding"));
                }
            }
            Ok(result)
        }
    }
    d.deserialize_map(Unique)
}
impl Policy {
    fn authenticate(&self, m: &Manifest, raw: &[u8], signature: &[u8]) -> Check<()> {
        let mut found = None;
        for key in &self.keys {
            ensure(hex(&key.public), TRUST)?;
            let mut bytes = [0; 32];
            for (i, b) in bytes.iter_mut().enumerate() {
                *b = u8::from_str_radix(&key.public[2 * i..2 * i + 2], 16).map_err(|_| TRUST)?;
            }
            if digest(&bytes) == m.signer_id {
                ensure(
                    found.is_none()
                        && !key.revoked
                        && key.purpose == "vapp"
                        && key.apps.contains(&m.app_id),
                    TRUST,
                )?;
                found = Some(VerifyingKey::from_bytes(&bytes).map_err(|_| TRUST)?);
            }
        }
        found
            .ok_or(TRUST)?
            .verify_strict(raw, &Signature::from_slice(signature).map_err(|_| SIG)?)
            .map_err(|_| SIG)?;
        if let Some(prior) = self.installed.get(&m.app_id) {
            ensure(prior.signer_id == m.signer_id, "SIGNER_MISMATCH")?;
            ensure(prior.version_code < m.version_code, "VERSION_CONFLICT")?;
        }
        Ok(())
    }
}
fn icon(data: &[u8]) -> Check<()> {
    let mut pos = 8;
    loop {
        let head = data.get(pos..pos + 8).ok_or(MISS)?;
        let n = u32::from_be_bytes(head[..4].try_into().map_err(|_| MISS)?) as usize;
        let end = pos + 12 + n;
        let chunk = data.get(pos + 4..end).ok_or(MISS)?;
        ensure(
            &head[4..] != b"acTL"
                && crc32fast::hash(&chunk[..n + 4]).to_be_bytes() == chunk[n + 4..],
            MISS,
        )?;
        pos = end;
        if &head[4..] == b"IEND" {
            ensure(pos == data.len() && n == 0, MISS)?;
            break;
        }
    }
    let mut decoder = png::Decoder::new(Cursor::new(data));
    decoder.set_ignore_text_chunk(true);
    decoder.set_ignore_iccp_chunk(true);
    let mut reader = decoder.read_info().map_err(|_| MISS)?;
    ensure(
        reader.info().size() == (512, 512) && reader.info().animation_control.is_none(),
        MISS,
    )?;
    let mut buf = vec![0; reader.output_buffer_size().ok_or(MISS)?];
    reader.next_frame(&mut buf).map_err(|_| MISS)?;
    reader.finish().map_err(|_| MISS)?;
    Ok(())
}
static REMOTE: LazyLock<regex_lite::Regex> = LazyLock::new(|| {
    regex_lite::Regex::new(r#"(?i)(?:\b(?:src|href)\s*=\s*["']?\s*|@import\s+["']?|url\(\s*["']?|\b(?:import|from)\s*\(?\s*["'])(?:https?:)?//"#).expect("static pattern")
});
fn verify(data: &[u8], policy: &Policy) -> Check<()> {
    let files = directory(data)?;
    let raw = files[MAN].output(M)?;
    let sig = files[SIGN].output(M)?;
    let m = Manifest::parse(&raw)?;
    policy.authenticate(&m, &raw, &sig)?;
    ensure(files.len() == m.resources.len() + 2, MISS)?;
    let mut total = 0;
    for r in &m.resources {
        let bytes = files
            .get(r.path.as_str())
            .ok_or(MISS)?
            .output((32 * M).min(256 * M - total))?;
        total += bytes.len();
        ensure(bytes.len() == r.size && digest(&bytes) == r.sha256, MISS)?;
        if r.media_type.starts_with("text/") || r.media_type == "application/json" {
            let text = std::str::from_utf8(&bytes).map_err(|_| MISS)?;
            if r.media_type.starts_with("text/") {
                ensure(!REMOTE.is_match(text), MISS)?;
            }
        }
        if r.path == m.icon {
            icon(&bytes)?;
        }
    }
    Ok(())
}
fn read(path: &str, limit: usize) -> Check<Vec<u8>> {
    let mut v = Vec::new();
    let f = File::open(path).map_err(|_| "INPUT_ERROR")?;
    let meta = f.metadata().map_err(|_| "INPUT_ERROR")?;
    ensure(meta.is_file(), "INPUT_ERROR")?;
    ensure(meta.len() <= limit as u64, LIMIT)?;
    f.take(limit as u64 + 1)
        .read_to_end(&mut v)
        .map_err(|_| "INPUT_ERROR")?;
    ensure(v.len() <= limit, LIMIT)?;
    Ok(v)
}
fn run() -> Check<()> {
    let args: Vec<_> = env::args().collect();
    if args
        .get(1)
        .is_some_and(|a| a == "--service" || a == "--lab")
    {
        return store::run(&args);
    }
    ensure(args.len() == 3, "INPUT_ERROR")?;
    let source = read(&args[2], M)?;
    let policy: Policy = serde_json::from_slice(&source).map_err(|_| TRUST)?;
    let obj: serde_json::Value = serde_json::from_slice(&source).map_err(|_| TRUST)?;
    ensure(
        obj.get("keys")
            .and_then(|v| v.as_array())
            .is_some_and(|v| v.iter().all(|k| k.is_object()))
            && obj
                .get("installed")
                .and_then(|v| v.as_object())
                .is_some_and(|v| v.values().all(|k| k.is_object())),
        TRUST,
    )?;
    let data = read(&args[1], 128 * M)?;
    verify(&data, &policy)?;
    println!("OK {}", digest(&data));
    Ok(())
}
fn main() -> std::process::ExitCode {
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(code) => {
            println!("{code}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fixed_signatures() {
        let policy: Policy =
            serde_json::from_slice(include_bytes!("../../vectors/policy.json")).unwrap();
        assert_eq!(
            verify(include_bytes!("../../vectors/notes.vapp"), &policy),
            Ok(())
        );
        assert_eq!(
            verify(include_bytes!("../../vectors/newline.vapp"), &policy),
            Err(SIG)
        );
        assert_eq!(
            verify(include_bytes!("../../vectors/script.vapp"), &policy),
            Err(MISS)
        );
    }
    #[test]
    fn truncation() {
        let b = include_bytes!("../../vectors/notes.vapp");
        for n in 0..b.len() {
            assert!(directory(&b[..n]).is_err())
        }
    }
    #[test]
    fn object_only() {
        let mut doc: serde_json::Value =
            serde_json::from_slice(include_bytes!("../../vectors/manifest.json")).unwrap();
        let r = &mut doc["resources"][0];
        *r = serde_json::json!([r["path"], r["size"], r["sha256"], r["mediaType"]]);
        assert!(Manifest::parse(&serde_json::to_vec(&doc).unwrap()).is_err());
    }
    #[test]
    fn file_prefixes() {
        assert!(unique(["app/a", "app/A/b"].into_iter()).is_err());
        assert!(unique(["app/a/b", "app/a"].into_iter()).is_err());
    }
}
