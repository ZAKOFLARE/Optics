//! HTTP Basic 认证（htpasswd：明文、{SHA}、$apr1$ MD5-crypt）与 IP 访问控制。

use crate::util;
use base64::Engine;
use sha1::Digest;
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::SystemTime;

type HtpasswdTable = HashMap<String, String>;
type HtpasswdEntry = (Option<SystemTime>, u64, HtpasswdTable);

static HTPASSWD_CACHE: Mutex<Option<HashMap<PathBuf, HtpasswdEntry>>> = Mutex::new(None);

/// 校验 Authorization: Basic。成功返回用户名。
pub fn verify_basic(auth_header: Option<&str>, file: &Path) -> Result<String, ()> {
    let Some(h) = auth_header else { return Err(()) };
    let Some(b64) = h.strip_prefix("Basic ").or_else(|| h.strip_prefix("basic ")) else { return Err(()) };
    let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(b64.trim()) else { return Err(()) };
    let Ok(creds) = String::from_utf8(raw) else { return Err(()) };
    let Some((user, pass)) = creds.split_once(':') else { return Err(()) };
    let entries = load_htpasswd(file);
    let Some(hash) = entries.get(user) else { return Err(()) };
    if verify_password(pass, hash) {
        Ok(user.to_string())
    } else {
        Err(())
    }
}

fn load_htpasswd(file: &Path) -> HashMap<String, String> {
    let md = std::fs::metadata(file).ok();
    let mtime = md.as_ref().and_then(|m| m.modified().ok());
    let size = md.as_ref().map(|m| m.len()).unwrap_or(0);
    let mut guard = HTPASSWD_CACHE.lock().unwrap();
    let map = guard.get_or_insert_with(HashMap::new);
    if let Some((mt, sz, entries)) = map.get(file) {
        if *mt == mtime && *sz == size {
            return entries.clone();
        }
    }
    let mut entries = HashMap::new();
    if let Ok(text) = std::fs::read_to_string(file) {
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some((u, h)) = line.split_once(':') {
                entries.insert(u.to_string(), h.to_string());
            }
        }
    }
    map.insert(file.to_path_buf(), (mtime, size, entries.clone()));
    entries
}

pub fn verify_password(pass: &str, hash: &str) -> bool {
    let hash = hash.trim();
    if let Some(rest) = hash.strip_prefix("{SHA}") {
        let digest = sha1::Sha1::digest(pass.as_bytes());
        return base64::engine::general_purpose::STANDARD.encode(digest) == rest;
    }
    if let Some(rest) = hash.strip_prefix("{PLAIN}") {
        return pass == rest;
    }
    if let Some(rest) = hash.strip_prefix("{PLAIN-UTF8}") {
        return pass == rest;
    }
    if hash.starts_with("$apr1$") {
        let salt = hash.trim_start_matches("$apr1$").split('$').next().unwrap_or("");
        return apr1_crypt(pass.as_bytes(), salt) == hash;
    }
    if hash.starts_with("$2y$") || hash.starts_with("$2b$") || hash.starts_with("$2a$") {
        // 没有引入 bcrypt 依赖；明确不支持而不是假装通过
        return false;
    }
    // 兼容 nginx 的明文条目
    pass == hash
}

fn to64(out: &mut String, mut v: u32, n: usize) {
    const ALPHABET: &[u8] = b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    for _ in 0..n {
        out.push(ALPHABET[(v & 0x3f) as usize] as char);
        v >>= 6;
    }
}

/// Apache APR1（`openssl passwd -apr1`）MD5-crypt
pub fn apr1_crypt(password: &[u8], salt: &str) -> String {
    let salt = salt.split('$').next().unwrap_or(salt);
    let mut ctx = md5::Context::new();
    ctx.consume(password);
    ctx.consume(b"$apr1$");
    ctx.consume(salt.as_bytes());

    let mut alt = md5::Context::new();
    alt.consume(password);
    alt.consume(salt.as_bytes());
    alt.consume(password);
    let alt = alt.compute();

    let mut pl = password.len() as isize;
    while pl > 0 {
        let take = pl.min(16) as usize;
        ctx.consume(&alt.0[..take]);
        pl -= 16;
    }
    let mut i = password.len();
    while i > 0 {
        if i & 1 != 0 {
            ctx.consume([0u8]);
        } else {
            ctx.consume(&password[0..1]);
        }
        i >>= 1;
    }
    let mut digest = ctx.compute().0;
    for i in 0..1000 {
        let mut c = md5::Context::new();
        if i & 1 != 0 {
            c.consume(password);
        } else {
            c.consume(digest);
        }
        if i % 3 != 0 {
            c.consume(salt.as_bytes());
        }
        if i % 7 != 0 {
            c.consume(password);
        }
        if i & 1 != 0 {
            c.consume(digest);
        } else {
            c.consume(password);
        }
        digest = c.compute().0;
    }
    let mut out = format!("$apr1${salt}$");
    to64(&mut out, ((digest[0] as u32) << 16) | ((digest[6] as u32) << 8) | digest[12] as u32, 4);
    to64(&mut out, ((digest[1] as u32) << 16) | ((digest[7] as u32) << 8) | digest[13] as u32, 4);
    to64(&mut out, ((digest[2] as u32) << 16) | ((digest[8] as u32) << 8) | digest[14] as u32, 4);
    to64(&mut out, ((digest[3] as u32) << 16) | ((digest[9] as u32) << 8) | digest[15] as u32, 4);
    to64(&mut out, ((digest[4] as u32) << 16) | ((digest[10] as u32) << 8) | digest[5] as u32, 4);
    to64(&mut out, digest[11] as u32, 2);
    out
}

/// 按顺序求值 allow/deny：先命中先算，未命中默认放行。
pub fn ip_allowed(rules: &[(bool, util::Cidr, String)], ip: Option<IpAddr>) -> bool {
    let Some(ip) = ip else {
        // 拿不到客户端 IP 时，只要有规则就按拒绝处理（安全取向）
        return rules.is_empty();
    };
    for (allow, cidr, _) in rules {
        if cidr.contains(ip) {
            return *allow;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apr1_matches_openssl() {
        // openssl passwd -apr1 -salt 12345678 password  →  $apr1$12345678$...
        // 这里用公认的参考向量
        assert_eq!(
            apr1_crypt(b"password", "hX9Q4VvN"),
            "$apr1$hX9Q4VvN$Wj9chU.JHoaZpk0e04Qp.0"
        );
    }

    #[test]
    fn sha_and_plain() {
        assert!(verify_password("secret", "{PLAIN}secret"));
        assert!(verify_password("secret", "secret"));
        // echo -n secret | openssl dgst -sha1 -binary | base64 = 5en6G6MezRroT3XKqkdPOmY/BfQ=
        assert!(verify_password("secret", "{SHA}5en6G6MezRroT3XKqkdPOmY/BfQ="));
        assert!(!verify_password("wrong", "{SHA}5en6G6MezRroT3XKqkdPOmY/BfQ="));
    }
}
