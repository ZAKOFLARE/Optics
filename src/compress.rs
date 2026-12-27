//! 压缩：Accept-Encoding 协商（q 值 + 显式 q=0 排除 + *），gzip / brotli / zstd 编码。

use std::io::Write;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Encoding {
    Gzip,
    Brotli,
    Zstd,
}

impl Encoding {
    pub fn token(&self) -> &'static str {
        match self {
            Encoding::Gzip => "gzip",
            Encoding::Brotli => "br",
            Encoding::Zstd => "zstd",
        }
    }
    pub fn from_token(t: &str) -> Option<Self> {
        match t.trim().to_ascii_lowercase().as_str() {
            "gzip" | "x-gzip" => Some(Encoding::Gzip),
            "br" => Some(Encoding::Brotli),
            "zstd" => Some(Encoding::Zstd),
            _ => None,
        }
    }
}

/// 解析 Accept-Encoding 为 (编码, q)。`*` 的 q 单独返回。
pub fn parse_accept_encoding(header: &str) -> (Vec<(Encoding, f32)>, Option<f32>, bool) {
    let mut out = Vec::new();
    let mut star: Option<f32> = None;
    let mut any_explicit = false;
    for part in header.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let mut it = part.split(';');
        let name = it.next().unwrap_or("").trim().to_ascii_lowercase();
        let mut q: f32 = 1.0;
        for p in it {
            let p = p.trim();
            if let Some(v) = p.strip_prefix("q=") {
                q = v.trim().parse::<f32>().unwrap_or(1.0).clamp(0.0, 1.0);
            }
        }
        if name == "*" {
            star = Some(q);
        } else if let Some(enc) = Encoding::from_token(&name) {
            any_explicit = true;
            out.push((enc, q));
        }
    }
    (out, star, any_explicit)
}

/// 选服务端偏好里客户端接受的编码。preference 决定同 q 时的优先级（如 br > zstd > gzip）。
pub fn choose_encoding(accept: &str, enabled: &[(Encoding, bool)], preference: &[Encoding]) -> Option<Encoding> {
    let (explicit, star, _) = parse_accept_encoding(accept);
    let mut best: Option<(Encoding, f32, usize)> = None;
    for (idx, pref) in preference.iter().enumerate() {
        let is_enabled = enabled.iter().any(|(e, on)| e == pref && *on);
        if !is_enabled {
            continue;
        }
        let q = explicit
            .iter()
            .find(|(e, _)| e == pref)
            .map(|(_, q)| *q)
            // 没有显式列出该编码时，只有 * 才能让它可用（且 q>0）
            .or(star);
        let Some(q) = q else { continue };
        if q <= 0.0 {
            continue;
        }
        let better = match &best {
            None => true,
            Some((_, bq, bidx)) => q > *bq || (q == *bq && idx < *bidx),
        };
        if better {
            best = Some((*pref, q, idx));
        }
    }
    best.map(|(e, _, _)| e)
}

pub fn compress(enc: Encoding, data: &[u8], level: u32) -> std::io::Result<Vec<u8>> {
    match enc {
        Encoding::Gzip => {
            let lvl = level.clamp(1, 9);
            let mut e = flate2::write::GzEncoder::new(Vec::with_capacity(data.len() / 2 + 64), flate2::Compression::new(lvl));
            e.write_all(data)?;
            e.finish()
        }
        Encoding::Brotli => {
            let q = level.clamp(1, 11);
            let mut out = Vec::with_capacity(data.len() / 2 + 64);
            {
                let mut w = brotli::CompressorWriter::new(&mut out, 4096, q, 22);
                w.write_all(data)?;
            }
            Ok(out)
        }
        Encoding::Zstd => zstd::stream::encode_all(data, level.clamp(1, 19) as i32),
    }
}

/// 判断 Content-Type 是否在可压缩列表里（支持 text/* 与精确类型，大小写不敏感）
pub fn type_matches(content_type: &str, types: &[String]) -> bool {
    let base = crate::util::mime_base(content_type).to_ascii_lowercase();
    for t in types {
        let t = t.trim().to_ascii_lowercase();
        if t.is_empty() {
            continue;
        }
        if t == "*" || t == "*/*" {
            return true;
        }
        if t == base {
            return true;
        }
        if let Some(prefix) = t.strip_suffix("/*") {
            if base.starts_with(&format!("{prefix}/")) {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn negotiate() {
        let en = [(Encoding::Gzip, true), (Encoding::Brotli, true), (Encoding::Zstd, false)];
        let pref = [Encoding::Brotli, Encoding::Zstd, Encoding::Gzip];
        assert_eq!(choose_encoding("gzip, deflate, br", &en, &pref), Some(Encoding::Brotli));
        assert_eq!(choose_encoding("gzip", &en, &pref), Some(Encoding::Gzip));
        assert_eq!(choose_encoding("gzip;q=0, br;q=0", &en, &pref), None);
        assert_eq!(choose_encoding("br;q=0.1, gzip;q=0.9", &en, &pref), Some(Encoding::Gzip));
        assert_eq!(choose_encoding("*", &en, &pref), Some(Encoding::Brotli));
        assert_eq!(choose_encoding("*;q=0", &en, &pref), None);
        assert_eq!(choose_encoding("identity", &en, &pref), None);
    }

    #[test]
    fn roundtrip_gzip() {
        let data = b"hello hello hello hello hello hello hello";
        let c = compress(Encoding::Gzip, data, 5).unwrap();
        assert!(c.len() < data.len());
        let mut out = Vec::new();
        std::io::copy(&mut flate2::read::GzDecoder::new(&c[..]), &mut out).unwrap();
        assert_eq!(out, data);
    }
}
