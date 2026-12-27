//! 内部响应模型：完整 body（可做过滤/压缩）或流式 body 二选一。

use bytes::Bytes;
use http::header::{HeaderName, HeaderValue, CONTENT_TYPE};
use http::{HeaderMap, Response, StatusCode};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;
pub type RespBody = BoxBody<Bytes, BoxError>;

pub fn full_body(b: impl Into<Bytes>) -> RespBody {
    Full::new(b.into()).map_err(|never| match never {}).boxed()
}

pub fn empty_body() -> RespBody {
    full_body(Bytes::new())
}

pub enum Payload {
    Full(Bytes),
    Stream(RespBody),
}

pub struct OutResp {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Payload,
    /// true = 网关自己生成的响应（静态/错误页等）；false = 来自上游
    pub generated: bool,
}

impl OutResp {
    pub fn empty(status: StatusCode) -> Self {
        Self { status, headers: HeaderMap::new(), body: Payload::Full(Bytes::new()), generated: true }
    }

    pub fn text(status: StatusCode, ct: &str, body: impl Into<Bytes>) -> Self {
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_str(ct).unwrap_or_else(|_| HeaderValue::from_static("text/plain; charset=utf-8")));
        Self { status, headers, body: Payload::Full(body.into()), generated: true }
    }

    pub fn html(status: StatusCode, body: impl Into<String>) -> Self {
        Self::text(status, "text/html; charset=utf-8", Bytes::from(body.into()))
    }

    pub fn error(status: StatusCode) -> Self {
        let code = status.as_u16();
        let reason = status.canonical_reason().unwrap_or("Error");
        let body = format!(
            "<!DOCTYPE html>\n<html>\n<head><title>{code} {reason}</title></head>\n<body>\n<center><h1>{code} {reason}</h1></center>\n<hr><center>optics</center>\n</body>\n</html>\n"
        );
        Self::html(status, body)
    }

    pub fn redirect(status: StatusCode, location: &str) -> Self {
        let mut r = Self::html(
            status,
            format!("<html><head><title>{} {}</title></head><body><center><h1>{} {}</h1></center><hr><center>optics</center></body></html>", status.as_u16(), status.canonical_reason().unwrap_or(""), status.as_u16(), status.canonical_reason().unwrap_or("")),
        );
        if let Ok(v) = HeaderValue::from_str(location) {
            r.headers.insert(http::header::LOCATION, v);
        }
        r
    }

    pub fn set_header(&mut self, name: &str, value: &str) {
        if let (Ok(n), Ok(v)) = (HeaderName::from_bytes(name.as_bytes()), HeaderValue::from_str(value)) {
            self.headers.insert(n, v);
        }
    }

    pub fn into_response(self) -> Response<RespBody> {
        let mut builder = Response::builder().status(self.status);
        if let Some(h) = builder.headers_mut() {
            *h = self.headers;
        }
        match self.body {
            Payload::Full(b) => builder.body(full_body(b)).unwrap(),
            Payload::Stream(b) => builder.body(b).unwrap(),
        }
    }
}
