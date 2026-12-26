//! Sign in with Apple provider:
//! - Verifies Apple `identity_token` JWTs (RS256) against Apple's JWKS (`https://appleid.apple.com/auth/keys`).
//! - Signs ES256 `client_secret` JWTs using a dedicated Sign in with Apple `.p8` private key.
//! - Exchanges `authorization_code` for Apple `refresh_token` (`POST /auth/token`).
//! - Revokes Apple `refresh_token` on account deletion (`POST /auth/revoke`, App Store Guideline 5.1.1(v)).
//! - Encrypts/decrypts Apple `refresh_token` at rest in `identities.secret_ciphertext` via AES-256-GCM.

use std::time::{Duration, Instant};

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::{STANDARD as BASE64_STD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use chrono::Utc;
use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::{Signature as P256Signature, SigningKey as P256SigningKey};
use p256::pkcs8::DecodePrivateKey as _;
use rand::rngs::OsRng;
use rand::RngCore;
use rsa::pkcs1v15::{Signature as RsaSignature, VerifyingKey as RsaVerifyingKey};
use rsa::signature::Verifier as _;
use rsa::{BigUint, RsaPublicKey};
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::RwLock;

use crate::error::ApiError;
use crate::jwt::sha256_hex;

const APPLE_ISSUER: &str = "https://appleid.apple.com";
const APPLE_JWKS_URL: &str = "https://appleid.apple.com/auth/keys";
const APPLE_TOKEN_URL: &str = "https://appleid.apple.com/auth/token";
const APPLE_REVOKE_URL: &str = "https://appleid.apple.com/auth/revoke";

const JWKS_CACHE_TTL: Duration = Duration::from_secs(6 * 3600);
const JWKS_FORCE_REFRESH_COOLDOWN: Duration = Duration::from_secs(60);
const CLOCK_SKEW_TOLERANCE_SEC: i64 = 60;
const CLIENT_SECRET_TTL_SEC: i64 = 300;
const AES_NONCE_LEN: usize = 12;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppleIdentityClaims {
    pub sub: String,
    pub aud: String,
    pub exp: i64,
    pub email: Option<String>,
    pub email_verified: bool,
    pub is_private_email: bool,
}

#[derive(Clone, Debug, Deserialize)]
struct AppleJwksResponse {
    keys: Vec<AppleJwk>,
}

#[derive(Clone, Debug, Deserialize)]
struct AppleJwk {
    kty: String,
    kid: String,
    #[serde(default)]
    alg: Option<String>,
    n: String,
    e: String,
}

#[derive(Clone, Debug)]
struct CachedJwks {
    keys: Vec<AppleJwk>,
    fetched_at: Instant,
}

#[derive(Debug, Deserialize)]
struct AppleJwtHeader {
    alg: String,
    kid: String,
}

#[derive(Debug, Deserialize)]
struct AppleIdTokenPayload {
    iss: String,
    sub: String,
    aud: String,
    exp: i64,
    #[serde(default)]
    iat: Option<i64>,
    #[serde(default)]
    nonce: Option<String>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default, deserialize_with = "deserialize_apple_bool_opt")]
    email_verified: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_apple_bool_opt")]
    is_private_email: Option<bool>,
}

#[derive(Debug, Serialize)]
struct ClientSecretHeader<'a> {
    alg: &'a str,
    kid: &'a str,
    typ: &'a str,
}

#[derive(Debug, Serialize)]
struct ClientSecretClaims<'a> {
    iss: &'a str,
    iat: i64,
    exp: i64,
    aud: &'a str,
    sub: &'a str,
}

#[derive(Debug, Deserialize)]
struct AppleTokenResponse {
    #[serde(default)]
    refresh_token: Option<String>,
}

#[derive(Debug, Deserialize)]
struct AppleErrorResponse {
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    error_description: Option<String>,
}

fn deserialize_apple_bool_opt<'de, D>(deserializer: D) -> Result<Option<bool>, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum BoolOrString {
        Bool(bool),
        Str(String),
    }

    let opt = Option::<BoolOrString>::deserialize(deserializer)?;
    Ok(match opt {
        Some(BoolOrString::Bool(b)) => Some(b),
        Some(BoolOrString::Str(s)) => match s.trim().to_ascii_lowercase().as_str() {
            "true" | "1" => Some(true),
            "false" | "0" => Some(false),
            _ => None,
        },
        None => None,
    })
}

fn constant_time_eq_str(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn decode_pem_input(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("empty Apple .p8 private key".to_string());
    }
    if trimmed.contains("-----BEGIN ") {
        return Ok(trimmed.replace("\\n", "\n"));
    }
    let compact: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
    let bytes = BASE64_STD
        .decode(compact.as_bytes())
        .map_err(|e| format!("invalid base64 Apple .p8 key: {e}"))?;
    let pem =
        String::from_utf8(bytes).map_err(|e| format!("decoded Apple .p8 key is not UTF-8: {e}"))?;
    if !pem.contains("-----BEGIN ") {
        return Err("decoded Apple .p8 key is missing PEM header".to_string());
    }
    Ok(pem)
}

#[derive(Clone)]
struct AppleSigningConfig {
    team_id: String,
    key_id: String,
    signing_key: P256SigningKey,
}

pub struct AppleAuthClient {
    http: reqwest::Client,
    allowed_client_ids: Vec<String>,
    signing: Option<AppleSigningConfig>,
    secret_aead_key: [u8; 32],
    allow_dev_auth: bool,
    jwks_cache: RwLock<Option<CachedJwks>>,
}

impl AppleAuthClient {
    pub fn new(
        team_id: Option<String>,
        key_id: Option<String>,
        private_key_p8: Option<String>,
        allowed_client_ids: Vec<String>,
        secret_encryption_seed: &[u8],
        allow_dev_auth: bool,
    ) -> Result<Self, String> {
        let signing = match (team_id, key_id, private_key_p8) {
            (Some(tid), Some(kid), Some(raw_p8)) => {
                let pem = decode_pem_input(&raw_p8)?;
                let signing_key = P256SigningKey::from_pkcs8_pem(&pem)
                    .map_err(|e| format!("failed to parse Apple .p8 ECDSA P-256 key: {e}"))?;
                Some(AppleSigningConfig {
                    team_id: tid,
                    key_id: kid,
                    signing_key,
                })
            }
            (None, None, None) => None,
            _ => {
                tracing::warn!(
                    "partial Apple signing config detected (need XQS_APPLE_TEAM_ID, XQS_APPLE_KEY_ID, and XQS_APPLE_PRIVATE_KEY_P8/PATH); token exchange & revoke disabled"
                );
                None
            }
        };

        let mut hasher = Sha256::new();
        hasher.update(b"xiangqix-apple-secret-v1:");
        hasher.update(secret_encryption_seed);
        let secret_aead_key: [u8; 32] = hasher.finalize().into();

        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|e| format!("build Apple HTTP client: {e}"))?;

        Ok(Self {
            http,
            allowed_client_ids,
            signing,
            secret_aead_key,
            allow_dev_auth,
            jwks_cache: RwLock::new(None),
        })
    }

    pub fn has_signing_key(&self) -> bool {
        self.signing.is_some()
    }

    pub fn default_client_id(&self) -> &str {
        self.allowed_client_ids
            .first()
            .map(String::as_str)
            .unwrap_or("com.xiangqix.app")
    }

    /// Encrypts an Apple `refresh_token` for storage in `identities.secret_ciphertext`.
    pub fn encrypt_refresh_token(&self, refresh_token: &str) -> Result<Vec<u8>, String> {
        let cipher = Aes256Gcm::new_from_slice(&self.secret_aead_key)
            .map_err(|e| format!("init AES-256-GCM: {e}"))?;
        let mut nonce_bytes = [0u8; AES_NONCE_LEN];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);
        let mut ciphertext = cipher
            .encrypt(nonce, refresh_token.as_bytes())
            .map_err(|e| format!("encrypt Apple refresh token: {e}"))?;
        let mut out = Vec::with_capacity(AES_NONCE_LEN + ciphertext.len());
        out.extend_from_slice(&nonce_bytes);
        out.append(&mut ciphertext);
        Ok(out)
    }

    /// Decrypts a stored `identities.secret_ciphertext` back into an Apple `refresh_token`.
    pub fn decrypt_refresh_token(&self, blob: &[u8]) -> Result<String, String> {
        if blob.len() <= AES_NONCE_LEN {
            return Err("stored Apple secret ciphertext is truncated".to_string());
        }
        let cipher = Aes256Gcm::new_from_slice(&self.secret_aead_key)
            .map_err(|e| format!("init AES-256-GCM: {e}"))?;
        let nonce = Nonce::from_slice(&blob[..AES_NONCE_LEN]);
        let plaintext = cipher
            .decrypt(nonce, &blob[AES_NONCE_LEN..])
            .map_err(|_| "failed to decrypt Apple refresh token".to_string())?;
        String::from_utf8(plaintext)
            .map_err(|e| format!("decrypted Apple refresh token is not UTF-8: {e}"))
    }

    /// Generates an ES256-signed Apple `client_secret` JWT (valid for 5 minutes).
    pub fn sign_client_secret(&self, client_id: &str, now_sec: i64) -> Result<String, String> {
        let cfg = self
            .signing
            .as_ref()
            .ok_or_else(|| "Apple .p8 signing key is not configured".to_string())?;

        let header = ClientSecretHeader {
            alg: "ES256",
            kid: &cfg.key_id,
            typ: "JWT",
        };
        let claims = ClientSecretClaims {
            iss: &cfg.team_id,
            iat: now_sec,
            exp: now_sec.saturating_add(CLIENT_SECRET_TTL_SEC),
            aud: APPLE_ISSUER,
            sub: client_id,
        };

        let header_b64 = URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(&header).map_err(|e| format!("encode header: {e}"))?);
        let claims_b64 = URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(&claims).map_err(|e| format!("encode claims: {e}"))?);
        let signing_input = format!("{header_b64}.{claims_b64}");

        let signature: P256Signature = cfg.signing_key.sign(signing_input.as_bytes());
        let sig_b64 = URL_SAFE_NO_PAD.encode(signature.to_bytes());
        Ok(format!("{signing_input}.{sig_b64}"))
    }

    /// Verifies an Apple `identity_token` JWT (or deterministic `dev_apple:` token when `allow_dev_auth` is on).
    pub async fn verify_identity_token(
        &self,
        identity_token: &str,
        raw_nonce: Option<&str>,
    ) -> Result<AppleIdentityClaims, ApiError> {
        let token = identity_token.trim();
        if token.is_empty() {
            return Err(ApiError::bad_request(
                "invalid_apple_token",
                "identityToken is required",
            ));
        }

        if let Some(dev_spec) = token.strip_prefix("dev_apple:") {
            if !self.allow_dev_auth {
                return Err(ApiError::unauthorized(
                    "invalid_apple_token",
                    "Apple identity token is invalid",
                ));
            }
            return self.parse_dev_token(dev_spec);
        }

        if self.allowed_client_ids.is_empty() {
            return Err(ApiError::service_unavailable(
                "apple_not_configured",
                "Apple client IDs are not configured on this server",
            ));
        }

        let (header, _, _) = split_and_decode_header(token)?;
        let jwk = self.resolve_jwk(&header.kid).await?;
        let now_sec = Utc::now().timestamp();
        verify_jwt_with_jwk(
            token,
            &jwk,
            &self.allowed_client_ids,
            raw_nonce,
            now_sec,
            true,
        )
    }

    /// Exchanges an Apple `authorization_code` for a long-lived Apple `refresh_token`.
    pub async fn exchange_authorization_code(
        &self,
        authorization_code: &str,
        client_id: &str,
    ) -> Result<Option<String>, ApiError> {
        let code = authorization_code.trim();
        if code.is_empty() {
            return Ok(None);
        }
        if self.allow_dev_auth && code.starts_with("dev_apple_code:") {
            return Ok(Some(format!(
                "dev_apple_rt:{}",
                &code["dev_apple_code:".len()..]
            )));
        }
        if !self.has_signing_key() {
            return Ok(None);
        }

        let client_secret = self
            .sign_client_secret(client_id, Utc::now().timestamp())
            .map_err(ApiError::internal)?;

        let resp = self
            .http
            .post(APPLE_TOKEN_URL)
            .form(&[
                ("client_id", client_id),
                ("client_secret", client_secret.as_str()),
                ("code", code),
                ("grant_type", "authorization_code"),
            ])
            .send()
            .await
            .map_err(|e| {
                tracing::warn!(error = %e, "Apple /auth/token request failed");
                ApiError::service_unavailable(
                    "apple_upstream_unavailable",
                    "Apple authentication service temporarily unavailable",
                )
            })?;

        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            let err_desc = serde_json::from_str::<AppleErrorResponse>(&body)
                .ok()
                .and_then(|e| e.error.or(e.error_description))
                .unwrap_or_else(|| format!("HTTP {status}"));
            tracing::warn!(status = %status, error = %err_desc, "Apple /auth/token rejected code");
            return Err(ApiError::unauthorized(
                "apple_code_exchange_failed",
                format!("Apple rejected authorization code: {err_desc}"),
            ));
        }

        let parsed: AppleTokenResponse = serde_json::from_str(&body).map_err(|e| {
            ApiError::internal(format!("failed to parse Apple /auth/token response: {e}"))
        })?;
        Ok(parsed.refresh_token.filter(|s| !s.trim().is_empty()))
    }

    /// Revokes a stored Apple `refresh_token` (`POST /auth/revoke`), retrying once on transient failure.
    pub async fn revoke_refresh_token(
        &self,
        refresh_token: &str,
        client_id: &str,
    ) -> Result<bool, String> {
        let token = refresh_token.trim();
        if token.is_empty() {
            return Ok(false);
        }
        if self.allow_dev_auth && token.starts_with("dev_apple_rt:") {
            return Ok(true);
        }
        if !self.has_signing_key() {
            return Err("Apple .p8 signing key is not configured for revocation".to_string());
        }

        let client_secret = self.sign_client_secret(client_id, Utc::now().timestamp())?;
        let mut last_err = String::new();
        for attempt in 0..2 {
            match self
                .http
                .post(APPLE_REVOKE_URL)
                .form(&[
                    ("client_id", client_id),
                    ("client_secret", client_secret.as_str()),
                    ("token", token),
                    ("token_type_hint", "refresh_token"),
                ])
                .send()
                .await
            {
                Ok(resp) if resp.status().is_success() => return Ok(true),
                Ok(resp) => {
                    let status = resp.status();
                    let text = resp.text().await.unwrap_or_default();
                    last_err = format!("Apple /auth/revoke HTTP {status}: {text}");
                }
                Err(e) => {
                    last_err = format!("Apple /auth/revoke transport error: {e}");
                }
            }
            if attempt == 0 {
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
        }
        Err(last_err)
    }

    fn parse_dev_token(&self, spec: &str) -> Result<AppleIdentityClaims, ApiError> {
        // Format: `dev_apple:<sub_seed>[|<email>[|real|private]]`
        let mut parts = spec.split('|');
        let seed = parts.next().unwrap_or("").trim();
        if seed.is_empty() {
            return Err(ApiError::bad_request(
                "invalid_apple_token",
                "dev_apple token seed must not be empty",
            ));
        }
        let email = parts
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_ascii_lowercase());
        let mode = parts.next().map(str::trim).unwrap_or("real");
        let is_private_email = mode.eq_ignore_ascii_case("private")
            || email
                .as_deref()
                .is_some_and(|e| e.ends_with("@privaterelay.appleid.com"));
        let email_verified = email.is_some() && !mode.eq_ignore_ascii_case("unverified");

        Ok(AppleIdentityClaims {
            sub: format!("apple_dev_{seed}"),
            aud: self.default_client_id().to_string(),
            exp: Utc::now().timestamp() + 600,
            email,
            email_verified,
            is_private_email,
        })
    }

    async fn resolve_jwk(&self, kid: &str) -> Result<AppleJwk, ApiError> {
        let now = Instant::now();
        let should_force_refresh = {
            let guard = self.jwks_cache.read().await;
            if let Some(cache) = guard.as_ref() {
                let fresh = now.saturating_duration_since(cache.fetched_at) < JWKS_CACHE_TTL;
                if fresh {
                    if let Some(found) = cache.keys.iter().find(|k| k.kid == kid) {
                        return Ok(found.clone());
                    }
                    // Unknown kid while cache is still fresh: refresh only if outside cooldown.
                    now.saturating_duration_since(cache.fetched_at) >= JWKS_FORCE_REFRESH_COOLDOWN
                } else {
                    true
                }
            } else {
                true
            }
        };

        if should_force_refresh {
            let keys = self.fetch_jwks().await?;
            let found = keys.iter().find(|k| k.kid == kid).cloned();
            {
                let mut guard = self.jwks_cache.write().await;
                *guard = Some(CachedJwks {
                    keys,
                    fetched_at: Instant::now(),
                });
            }
            if let Some(k) = found {
                return Ok(k);
            }
        }

        Err(ApiError::unauthorized(
            "invalid_apple_token",
            "Apple signing key (kid) was not recognized",
        ))
    }

    async fn fetch_jwks(&self) -> Result<Vec<AppleJwk>, ApiError> {
        let resp = self.http.get(APPLE_JWKS_URL).send().await.map_err(|e| {
            tracing::warn!(error = %e, "failed to fetch Apple JWKS");
            ApiError::service_unavailable(
                "apple_upstream_unavailable",
                "failed to fetch Apple signing keys",
            )
        })?;
        if !resp.status().is_success() {
            return Err(ApiError::service_unavailable(
                "apple_upstream_unavailable",
                format!("Apple JWKS returned HTTP {}", resp.status()),
            ));
        }
        let parsed: AppleJwksResponse = resp.json().await.map_err(|e| {
            ApiError::service_unavailable(
                "apple_upstream_unavailable",
                format!("invalid Apple JWKS payload: {e}"),
            )
        })?;
        if parsed.keys.is_empty() {
            return Err(ApiError::service_unavailable(
                "apple_upstream_unavailable",
                "Apple JWKS returned empty key set",
            ));
        }
        Ok(parsed.keys)
    }
}

fn split_and_decode_header(token: &str) -> Result<(AppleJwtHeader, &str, &str), ApiError> {
    let mut parts = token.split('.');
    let header_b64 = parts.next().ok_or_else(|| {
        ApiError::unauthorized("invalid_apple_token", "malformed Apple identity token")
    })?;
    let payload_b64 = parts.next().ok_or_else(|| {
        ApiError::unauthorized("invalid_apple_token", "malformed Apple identity token")
    })?;
    let sig_b64 = parts.next().ok_or_else(|| {
        ApiError::unauthorized("invalid_apple_token", "malformed Apple identity token")
    })?;
    if parts.next().is_some() {
        return Err(ApiError::unauthorized(
            "invalid_apple_token",
            "malformed Apple identity token",
        ));
    }

    let header_bytes = URL_SAFE_NO_PAD
        .decode(header_b64)
        .map_err(|_| ApiError::unauthorized("invalid_apple_token", "invalid token header"))?;
    let header: AppleJwtHeader = serde_json::from_slice(&header_bytes)
        .map_err(|_| ApiError::unauthorized("invalid_apple_token", "invalid token header json"))?;

    if header.alg != "RS256" || header.kid.trim().is_empty() {
        return Err(ApiError::unauthorized(
            "invalid_apple_token",
            "unsupported Apple token algorithm or missing kid",
        ));
    }
    Ok((header, payload_b64, sig_b64))
}

fn verify_jwt_with_jwk(
    token: &str,
    jwk: &AppleJwk,
    allowed_client_ids: &[String],
    raw_nonce: Option<&str>,
    now_sec: i64,
    require_nonce: bool,
) -> Result<AppleIdentityClaims, ApiError> {
    if jwk.kty != "RSA" {
        return Err(ApiError::unauthorized(
            "invalid_apple_token",
            "unexpected Apple JWK key type",
        ));
    }
    if let Some(alg) = jwk.alg.as_deref() {
        if alg != "RS256" {
            return Err(ApiError::unauthorized(
                "invalid_apple_token",
                "unexpected Apple JWK algorithm",
            ));
        }
    }

    let (_, payload_b64, sig_b64) = split_and_decode_header(token)?;
    let header_b64 = token.split('.').next().unwrap_or("");
    let signing_input = format!("{header_b64}.{payload_b64}");

    let n_bytes = URL_SAFE_NO_PAD
        .decode(&jwk.n)
        .map_err(|_| ApiError::internal("invalid Apple JWK modulus"))?;
    let e_bytes = URL_SAFE_NO_PAD
        .decode(&jwk.e)
        .map_err(|_| ApiError::internal("invalid Apple JWK exponent"))?;
    let pub_key = RsaPublicKey::new(
        BigUint::from_bytes_be(&n_bytes),
        BigUint::from_bytes_be(&e_bytes),
    )
    .map_err(|e| ApiError::internal(format!("invalid Apple RSA public key: {e}")))?;

    let sig_bytes = URL_SAFE_NO_PAD
        .decode(sig_b64)
        .map_err(|_| ApiError::unauthorized("invalid_apple_token", "invalid token signature"))?;
    let signature = RsaSignature::try_from(sig_bytes.as_slice())
        .map_err(|_| ApiError::unauthorized("invalid_apple_token", "invalid signature length"))?;
    let verifying_key = RsaVerifyingKey::<Sha256>::new(pub_key);
    verifying_key
        .verify(signing_input.as_bytes(), &signature)
        .map_err(|_| {
            ApiError::unauthorized("invalid_apple_token", "Apple token signature invalid")
        })?;

    let payload_bytes = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .map_err(|_| ApiError::unauthorized("invalid_apple_token", "invalid token payload"))?;
    let payload: AppleIdTokenPayload = serde_json::from_slice(&payload_bytes)
        .map_err(|_| ApiError::unauthorized("invalid_apple_token", "invalid Apple token claims"))?;

    if payload.iss != APPLE_ISSUER {
        return Err(ApiError::unauthorized(
            "invalid_apple_token",
            "Apple token issuer mismatch",
        ));
    }
    if !allowed_client_ids.iter().any(|c| c == &payload.aud) {
        return Err(ApiError::unauthorized(
            "invalid_apple_token",
            "Apple token audience mismatch",
        ));
    }
    if payload.sub.trim().is_empty() {
        return Err(ApiError::unauthorized(
            "invalid_apple_token",
            "Apple token subject is empty",
        ));
    }
    if payload.exp <= now_sec.saturating_sub(CLOCK_SKEW_TOLERANCE_SEC) {
        return Err(ApiError::unauthorized(
            "apple_token_expired",
            "Apple identity token has expired",
        ));
    }
    if let Some(iat) = payload.iat {
        if iat > now_sec.saturating_add(CLOCK_SKEW_TOLERANCE_SEC) {
            return Err(ApiError::unauthorized(
                "invalid_apple_token",
                "Apple token issued-at time is in the future",
            ));
        }
    }

    match (
        payload.nonce.as_deref(),
        raw_nonce.map(str::trim).filter(|s| !s.is_empty()),
    ) {
        (Some(token_nonce), Some(client_raw_nonce)) => {
            let expected = sha256_hex(client_raw_nonce);
            if !constant_time_eq_str(&token_nonce.to_ascii_lowercase(), &expected) {
                return Err(ApiError::unauthorized(
                    "apple_nonce_mismatch",
                    "Apple token nonce verification failed",
                ));
            }
        }
        (Some(_), None) => {
            return Err(ApiError::unauthorized(
                "apple_nonce_mismatch",
                "missing raw nonce for Apple token verification",
            ));
        }
        (None, Some(_)) => {
            return Err(ApiError::unauthorized(
                "apple_nonce_mismatch",
                "Apple token did not carry the expected nonce",
            ));
        }
        (None, None) if require_nonce => {
            return Err(ApiError::bad_request(
                "apple_nonce_required",
                "nonce is required for Sign in with Apple verification",
            ));
        }
        (None, None) => {}
    }

    let email = payload
        .email
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase());
    let is_private_email = payload.is_private_email.unwrap_or_else(|| {
        email
            .as_deref()
            .is_some_and(|e| e.ends_with("@privaterelay.appleid.com"))
    });

    Ok(AppleIdentityClaims {
        sub: payload.sub,
        aud: payload.aud,
        exp: payload.exp,
        email,
        email_verified: payload.email_verified.unwrap_or(false),
        is_private_email,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::VerifyingKey as P256VerifyingKey;
    use p256::pkcs8::EncodePrivateKey as _;
    use rsa::pkcs1v15::SigningKey as RsaSigningKey;
    use rsa::signature::{RandomizedSigner as _, SignatureEncoding as _};
    use rsa::traits::PublicKeyParts as _;
    use rsa::RsaPrivateKey;
    use serde_json::json;

    fn mint_test_apple_jwt(
        priv_key: &RsaPrivateKey,
        kid: &str,
        claims: serde_json::Value,
    ) -> String {
        let header = json!({ "alg": "RS256", "kid": kid, "typ": "JWT" });
        let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
        let claims_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap());
        let signing_input = format!("{header_b64}.{claims_b64}");
        let signing_key = RsaSigningKey::<Sha256>::new(priv_key.clone());
        let sig = signing_key.sign_with_rng(&mut OsRng, signing_input.as_bytes());
        let sig_b64 = URL_SAFE_NO_PAD.encode(sig.to_bytes());
        format!("{signing_input}.{sig_b64}")
    }

    fn jwk_from_rsa(pub_key: &RsaPublicKey, kid: &str) -> AppleJwk {
        AppleJwk {
            kty: "RSA".to_string(),
            kid: kid.to_string(),
            alg: Some("RS256".to_string()),
            n: URL_SAFE_NO_PAD.encode(pub_key.n().to_bytes_be()),
            e: URL_SAFE_NO_PAD.encode(pub_key.e().to_bytes_be()),
        }
    }

    #[test]
    fn rs256_identity_token_verification_and_claim_guards() {
        let priv_key = RsaPrivateKey::new(&mut OsRng, 2048).unwrap();
        let pub_key = RsaPublicKey::from(&priv_key);
        let jwk = jwk_from_rsa(&pub_key, "kid-1");
        let allowed = vec!["com.xiangqix.app".to_string()];
        let raw_nonce = "random-nonce-xyz-123";
        let hashed_nonce = sha256_hex(raw_nonce);
        let now = 1_800_000_000_i64;

        let valid_jwt = mint_test_apple_jwt(
            &priv_key,
            "kid-1",
            json!({
                "iss": "https://appleid.apple.com",
                "sub": "001234.abcdef9876543210.0123",
                "aud": "com.xiangqix.app",
                "iat": now - 10,
                "exp": now + 600,
                "nonce": hashed_nonce,
                "email": "Player@iCloud.com",
                "email_verified": "true",
                "is_private_email": "false"
            }),
        );

        let verified =
            verify_jwt_with_jwk(&valid_jwt, &jwk, &allowed, Some(raw_nonce), now, true).unwrap();
        assert_eq!(verified.sub, "001234.abcdef9876543210.0123");
        assert_eq!(verified.aud, "com.xiangqix.app");
        assert_eq!(verified.email.as_deref(), Some("player@icloud.com"));
        assert!(verified.email_verified);
        assert!(!verified.is_private_email);

        // Wrong nonce is rejected.
        assert!(verify_jwt_with_jwk(&valid_jwt, &jwk, &allowed, Some("wrong"), now, true).is_err());

        // Expired token is rejected.
        assert!(
            verify_jwt_with_jwk(&valid_jwt, &jwk, &allowed, Some(raw_nonce), now + 700, true)
                .is_err()
        );

        // Wrong audience is rejected.
        assert!(verify_jwt_with_jwk(
            &valid_jwt,
            &jwk,
            &["com.other.app".to_string()],
            Some(raw_nonce),
            now,
            true
        )
        .is_err());

        // Private relay email boolean detection.
        let private_jwt = mint_test_apple_jwt(
            &priv_key,
            "kid-1",
            json!({
                "iss": "https://appleid.apple.com",
                "sub": "009999.privateuser",
                "aud": "com.xiangqix.app",
                "iat": now,
                "exp": now + 600,
                "nonce": hashed_nonce,
                "email": "xyz@privaterelay.appleid.com",
                "email_verified": true,
                "is_private_email": true
            }),
        );
        let priv_claims =
            verify_jwt_with_jwk(&private_jwt, &jwk, &allowed, Some(raw_nonce), now, true).unwrap();
        assert!(priv_claims.email_verified);
        assert!(priv_claims.is_private_email);
    }

    #[test]
    fn es256_client_secret_and_refresh_token_encryption_roundtrip() {
        let p256_key = P256SigningKey::random(&mut OsRng);
        let verifying_key = P256VerifyingKey::from(&p256_key);
        let pem = p256_key
            .to_pkcs8_pem(p256::pkcs8::LineEnding::LF)
            .unwrap()
            .to_string();
        let pem_b64 = BASE64_STD.encode(pem.as_bytes());

        let client = AppleAuthClient::new(
            Some("46NEWP9P8W".to_string()),
            Some("TESTKEY123".to_string()),
            Some(pem_b64),
            vec!["com.xiangqix.app".to_string()],
            b"unit-test-secret-seed",
            false,
        )
        .unwrap();

        assert!(client.has_signing_key());

        let now = 1_800_000_000_i64;
        let secret_jwt = client.sign_client_secret("com.xiangqix.app", now).unwrap();
        let parts: Vec<&str> = secret_jwt.split('.').collect();
        assert_eq!(parts.len(), 3);
        let signing_input = format!("{}.{}", parts[0], parts[1]);
        let sig_bytes = URL_SAFE_NO_PAD.decode(parts[2]).unwrap();
        assert_eq!(sig_bytes.len(), 64);
        let sig = P256Signature::from_slice(&sig_bytes).unwrap();
        verifying_key
            .verify(signing_input.as_bytes(), &sig)
            .expect("ES256 client_secret signature must verify");

        let header: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[0]).unwrap()).unwrap();
        let claims: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();
        assert_eq!(header["alg"], "ES256");
        assert_eq!(header["kid"], "TESTKEY123");
        assert_eq!(claims["iss"], "46NEWP9P8W");
        assert_eq!(claims["sub"], "com.xiangqix.app");
        assert_eq!(claims["aud"], "https://appleid.apple.com");
        assert_eq!(claims["exp"], now + CLIENT_SECRET_TTL_SEC);

        // AES-256-GCM refresh_token encryption roundtrip.
        let encrypted = client
            .encrypt_refresh_token("r1234567890.apple.refresh.token")
            .unwrap();
        assert_ne!(encrypted, b"r1234567890.apple.refresh.token");
        let decrypted = client.decrypt_refresh_token(&encrypted).unwrap();
        assert_eq!(decrypted, "r1234567890.apple.refresh.token");
    }
}
