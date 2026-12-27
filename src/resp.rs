//! 内部响应模型：完整 body（可做过滤/压缩）或流式 body 二选一。
//! 流式 body 是自定义的帧流（Data / Trailers），不依赖 hyper / http-body。

use bytes::Bytes;
use futures_util::{Stream, StreamExt};
use http::header::{HeaderName, HeaderValue, CONTENT_TYPE};
use http::{HeaderMap, StatusCode};
use std::pin::Pin;

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// 响应/请求体的最小帧模型：数据帧 + 尾部 trailer（gRPC 需要）。
pub enum BodyFrame {
    Data(Bytes),
    Trailers(HeaderMap),
}

/// 装箱帧流：`Send + 'static`，可直接在连接任务与后续处理器之间传递。
pub type RespBody = Pin<Box<dyn Stream<Item = Result<BodyFrame, BoxError>> + Send>>;

pub fn empty_body() -> RespBody {
    Box::pin(futures_util::stream::empty())
}

pub fn full_body(b: impl Into<Bytes>) -> RespBody {
    let b = b.into();
    if b.is_empty() {
        return empty_body();
    }
    Box::pin(futures_util::stream::iter(vec![Ok(BodyFrame::Data(b))]))
}

pub fn frame_stream<S>(s: S) -> RespBody
where
    S: Stream<Item = Result<BodyFrame, BoxError>> + Send + 'static,
{
    Box::pin(s)
}

/// 读完整个 body 成字节（忽略 trailers）
pub async fn collect_body(mut body: RespBody) -> Result<Bytes, BoxError> {
    let mut out = bytes::BytesMut::new();
    while let Some(item) = body.next().await {
        if let BodyFrame::Data(d) = item? {
            out.extend_from_slice(&d);
        }
    }
    Ok(out.freeze())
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
}
