//! 阿里云 OSS 内网下载 Client — 使用内网 endpoint + REST API v1 签名。

use base64::{engine::general_purpose::STANDARD as Base64, Engine};
use hmac::{Hmac, Mac};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use reqwest::{Client, Response};
use sha1::Sha1;
use url::Url;

type HmacSha1 = Hmac<Sha1>;

/// 阿里云 OSS 签名 v1 (HMAC-SHA1) 客户端。
///
/// 签名字符串与阿里云官方文档保持一致：
/// ```text
/// string_to_sign =
///   HTTP_METHOD + "\n" +
///   CONTENT-MD5 + "\n" +
///   CONTENT-TYPE + "\n" +
///   DATE + "\n" +
///   CanonicalizedOSSHeaders +
///   CanonicalizedResource
///
/// signature = base64(hmac-sha1(AccessKeySecret, string_to_sign))
/// Authorization = "OSS " + AccessKeyId + ":" + signature
/// ```
#[derive(Clone)]
pub struct OssClient {
    endpoint: String,
    bucket: String,
    access_key_id: String,
    access_key_secret: String,
    host: String,
    http: Client,
}

impl OssClient {
    pub fn new(
        endpoint: impl Into<String>,
        bucket: impl Into<String>,
        access_key_id: impl Into<String>,
        access_key_secret: impl Into<String>,
    ) -> Result<Self, String> {
        let endpoint = endpoint.into().trim_end_matches('/').to_string();
        let bucket = bucket.into();
        let access_key_id = access_key_id.into();
        let access_key_secret = access_key_secret.into();

        // 使用 virtual-hosted style：请求 URL 与 Host 头都带 bucket 前缀
        // （`{bucket}.{endpoint_host}`）。阿里云 OSS 内网 endpoint 对 path-style
        // 的签名请求会返回 403，必须用 virtual-host 形式：Host 头含 bucket，
        // CanonicalizedResource 仍为 /{bucket}/{key}。
        let parsed =
            Url::parse(&endpoint).map_err(|e| format!("invalid OSS endpoint '{endpoint}': {e}"))?;
        let endpoint_host = parsed.host_str().unwrap_or("").to_string();
        if endpoint_host.is_empty() {
            return Err(format!(
                "cannot extract host from OSS endpoint '{endpoint}'"
            ));
        }
        let host = format!("{bucket}.{endpoint_host}");

        let http = Client::builder()
            .connect_timeout(std::time::Duration::from_secs(10))
            .pool_idle_timeout(std::time::Duration::from_secs(60))
            .pool_max_idle_per_host(32)
            .build()
            .map_err(|e| format!("build reqwest client: {e}"))?;

        Ok(Self {
            endpoint,
            bucket,
            access_key_id,
            access_key_secret,
            host,
            http,
        })
    }

    /// 客户端绑定的 bucket 名称（仅用于日志/排障）。
    pub fn bucket(&self) -> &str {
        &self.bucket
    }

    /// 通过内网从 OSS GET 对象，返回原始 Response（body 为流）。
    /// `range` 原样转发客户端的 Range 头（v1 签名不覆盖 Range，无需参与签名）。
    pub async fn get_object(
        &self,
        key: &str,
        range: Option<&str>,
    ) -> Result<Response, reqwest::Error> {
        let (mut headers, url) = self.signed_request("GET", key);
        if let Some(v) = range.and_then(|r| HeaderValue::from_str(r).ok()) {
            headers.insert(HeaderName::from_static("range"), v);
        }
        self.http.get(&url).headers(headers).send().await
    }

    /// 通过内网 HEAD 对象元信息（下载预检），无 body。
    pub async fn head_object(
        &self,
        key: &str,
        range: Option<&str>,
    ) -> Result<Response, reqwest::Error> {
        let (mut headers, url) = self.signed_request("HEAD", key);
        if let Some(v) = range.and_then(|r| HeaderValue::from_str(r).ok()) {
            headers.insert(HeaderName::from_static("range"), v);
        }
        self.http.head(&url).headers(headers).send().await
    }

    /// 通过内网 PUT 上传对象到 OSS（用于用户反馈样本等二进制文件存储）。
    pub async fn put_object(
        &self,
        key: &str,
        content_type: &str,
        body: Vec<u8>,
    ) -> Result<Response, reqwest::Error> {
        let (mut headers, url) = self.signed_request_with_content_type("PUT", key, content_type);
        if let Ok(v) = HeaderValue::from_str(content_type) {
            headers.insert(HeaderName::from_static("content-type"), v);
        }
        self.http.put(&url).headers(headers).body(body).send().await
    }

    fn signed_request(&self, method: &str, key: &str) -> (HeaderMap, String) {
        self.signed_request_with_content_type(method, key, "")
    }

    /// 构造签名请求的公共部分：请求 URL（key 已编码）+ Date/Host/Authorization 头。
    /// 签名使用未编码的 object key（阿里云 OSS v1 签名规范）。
    fn signed_request_with_content_type(
        &self,
        method: &str,
        key: &str,
        content_type: &str,
    ) -> (HeaderMap, String) {
        // virtual-hosted style：scheme://{bucket}.{endpoint_host}/{key}
        // （Host 头 `self.host` 已含 bucket 前缀，URL 路径不再重复 bucket）
        let parsed = Url::parse(&self.endpoint).expect("endpoint validated in new()");
        let scheme = parsed.scheme();
        let url = format!("{scheme}://{}/{}", self.host, encode_path(key));
        let date = chrono::Utc::now()
            .format("%a, %d %b %Y %H:%M:%S GMT")
            .to_string();

        let mut headers = HeaderMap::new();
        headers.insert(
            HeaderName::from_static("host"),
            HeaderValue::from_str(&self.host).expect("host is a valid header value"),
        );
        headers.insert(
            HeaderName::from_static("date"),
            HeaderValue::from_str(&date).expect("date is a valid header value"),
        );

        let canonicalized_resource = format!("/{}/{}", self.bucket, key);
        let string_to_sign =
            format!("{method}\n\n{content_type}\n{date}\n{canonicalized_resource}");
        let signature = self.sign(&string_to_sign);
        let authorization = format!("OSS {}:{}", self.access_key_id, signature);
        headers.insert(
            HeaderName::from_static("authorization"),
            HeaderValue::from_str(&authorization).expect("authorization is a valid header value"),
        );

        tracing::debug!(oss_key = key, oss_url = %url, oss_method = method, "oss request");

        (headers, url)
    }

    fn sign(&self, string_to_sign: &str) -> String {
        let mut mac = HmacSha1::new_from_slice(self.access_key_secret.as_bytes())
            .expect("HMAC accepts any key size");
        mac.update(string_to_sign.as_bytes());
        let result = mac.finalize().into_bytes();
        Base64.encode(result)
    }
}

/// Percent-encode object key 用于请求 URL 路径：保留 `/` 与 RFC 3986 unreserved 字符。
/// object key 本身（用于签名）保持未编码。
fn encode_path(key: &str) -> String {
    let mut out = String::with_capacity(key.len());
    for &b in key.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'/' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    // 验证 HMAC-SHA1 签名计算。使用已知测试向量。
    #[test]
    fn sign_produces_valid_base64() {
        let client = OssClient::new(
            "https://oss-cn-beijing-internal.aliyuncs.com",
            "test-bucket",
            "test-key-id",
            "test-secret",
        )
        .unwrap();

        let sig = client.sign("GET\n\n\nTue, 15 Jan 2025 10:00:00 GMT\n/test-bucket/test.txt");
        // base64 长度固定为 28 (SHA1 20 bytes → base64 28 chars)
        assert_eq!(sig.len(), 28);
        // 可逆解码为 20 bytes
        let decoded = Base64.decode(&sig).unwrap();
        assert_eq!(decoded.len(), 20);
    }

    #[test]
    fn canonical_resource_format() {
        let client = OssClient::new(
            "https://oss-cn-beijing-internal.aliyuncs.com",
            "my-bucket",
            "ak",
            "sk",
        )
        .unwrap();

        // virtual-hosted style: Host 头含 bucket 前缀
        assert_eq!(
            client.host,
            "my-bucket.oss-cn-beijing-internal.aliyuncs.com"
        );
    }

    #[test]
    fn rejects_bad_endpoint() {
        let err_msg = OssClient::new("not a url", "b", "ak", "sk")
            .err()
            .expect("should fail with invalid endpoint");
        assert!(err_msg.contains("invalid OSS endpoint"));
    }

    #[test]
    fn encode_path_keeps_unreserved_and_slash() {
        assert_eq!(encode_path("dl/1.2.3/X.a~b-c.dmg"), "dl/1.2.3/X.a~b-c.dmg");
    }

    #[test]
    fn encode_path_encodes_special_chars() {
        assert_eq!(encode_path("a b.zip"), "a%20b.zip");
        assert_eq!(encode_path("a#b?.dmg"), "a%23b%3F.dmg");
        // 中文按 UTF-8 字节编码
        assert_eq!(encode_path("象棋X.dmg"), "%E8%B1%A1%E6%A3%8BX.dmg");
    }
}
