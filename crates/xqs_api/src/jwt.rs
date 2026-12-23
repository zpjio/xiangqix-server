//! Ed25519 (EdDSA) JWT signing/verification and opaque refresh token hashing.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use xqs_domain::PlanFeatures;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Claims {
    pub iss: String,
    pub sub: Uuid,
    pub sid: Uuid,
    pub iat: i64,
    pub exp: i64,
}

/// Default TTL for Ed25519-signed desktop entitlement leases (72 hours / 3 days).
pub const ENTITLEMENT_LEASE_TTL_SEC: i64 = 259_200;

/// Signed entitlement lease payload verified offline/online by the desktop client.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EntitlementLeaseClaims {
    pub iss: String,
    pub sub: Uuid,
    pub sid: Uuid,
    pub plan_code: String,
    pub expires_at: Option<i64>,
    pub link_auto_play: bool,
    pub ai_coach: bool,
    #[serde(default)]
    pub ai_coach_daily: u32,
    pub live_broadcast: bool,
    pub iat: i64,
    pub exp: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct JwtHeader {
    alg: String,
    typ: String,
    kid: String,
}

#[derive(Clone)]
pub struct JwtKeys {
    signing: SigningKey,
    verifying: VerifyingKey,
    kid: String,
    pub issuer: String,
    pub access_ttl_sec: u64,
}

impl JwtKeys {
    pub fn from_hex_seed(
        hex_seed: &str,
        issuer: String,
        access_ttl_sec: u64,
    ) -> Result<Self, String> {
        let bytes =
            hex::decode(hex_seed.trim()).map_err(|e| format!("invalid hex JWT seed: {e}"))?;
        let seed: [u8; 32] = bytes
            .try_into()
            .map_err(|_| "JWT seed must be exactly 32 bytes (64 hex chars)".to_string())?;
        let signing = SigningKey::from_bytes(&seed);
        Ok(Self::from_signing_key(signing, issuer, access_ttl_sec))
    }

    pub fn generate_ephemeral(issuer: String, access_ttl_sec: u64) -> Self {
        let signing = SigningKey::generate(&mut OsRng);
        Self::from_signing_key(signing, issuer, access_ttl_sec)
    }

    fn from_signing_key(signing: SigningKey, issuer: String, access_ttl_sec: u64) -> Self {
        let verifying = signing.verifying_key();
        let pub_hash = Sha256::digest(verifying.as_bytes());
        let kid = hex::encode(&pub_hash[..4]);
        Self {
            signing,
            verifying,
            kid,
            issuer,
            access_ttl_sec,
        }
    }

    pub fn sign_access_token(
        &self,
        user_id: Uuid,
        session_id: Uuid,
        now_sec: i64,
    ) -> Result<String, String> {
        let header = JwtHeader {
            alg: "EdDSA".to_string(),
            typ: "JWT".to_string(),
            kid: self.kid.clone(),
        };
        let claims = Claims {
            iss: self.issuer.clone(),
            sub: user_id,
            sid: session_id,
            iat: now_sec,
            exp: now_sec.saturating_add(i64::try_from(self.access_ttl_sec).unwrap_or(3600)),
        };

        let header_b64 = URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(&header).map_err(|e| format!("encode JWT header: {e}"))?);
        let claims_b64 = URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(&claims).map_err(|e| format!("encode JWT claims: {e}"))?);
        let signing_input = format!("{header_b64}.{claims_b64}");
        let sig = self.signing.sign(signing_input.as_bytes());
        let sig_b64 = URL_SAFE_NO_PAD.encode(sig.to_bytes());
        Ok(format!("{signing_input}.{sig_b64}"))
    }

    pub fn verify_access_token(&self, token: &str, now_sec: i64) -> Result<Claims, String> {
        let mut parts = token.split('.');
        let header_b64 = parts.next().ok_or("malformed JWT")?;
        let claims_b64 = parts.next().ok_or("malformed JWT")?;
        let sig_b64 = parts.next().ok_or("malformed JWT")?;
        if parts.next().is_some() {
            return Err("malformed JWT".to_string());
        }

        let header_bytes = URL_SAFE_NO_PAD
            .decode(header_b64)
            .map_err(|_| "invalid JWT header base64".to_string())?;
        let header: JwtHeader = serde_json::from_slice(&header_bytes)
            .map_err(|_| "invalid JWT header json".to_string())?;
        if header.alg != "EdDSA" || header.typ != "JWT" {
            return Err("unsupported JWT alg or typ".to_string());
        }

        let sig_bytes = URL_SAFE_NO_PAD
            .decode(sig_b64)
            .map_err(|_| "invalid JWT signature base64".to_string())?;
        let sig_arr: [u8; 64] = sig_bytes
            .try_into()
            .map_err(|_| "invalid Ed25519 signature length".to_string())?;
        let sig = Signature::from_bytes(&sig_arr);

        let signing_input = format!("{header_b64}.{claims_b64}");
        self.verifying
            .verify(signing_input.as_bytes(), &sig)
            .map_err(|_| "invalid JWT signature".to_string())?;

        let claims_bytes = URL_SAFE_NO_PAD
            .decode(claims_b64)
            .map_err(|_| "invalid JWT claims base64".to_string())?;
        let claims: Claims = serde_json::from_slice(&claims_bytes)
            .map_err(|_| "invalid JWT claims json".to_string())?;

        if claims.iss != self.issuer {
            return Err("invalid JWT issuer".to_string());
        }
        if claims.exp <= now_sec {
            return Err("JWT expired".to_string());
        }
        Ok(claims)
    }

    /// Returns the 32-byte Ed25519 verifying key encoded as 64 lowercase hex characters.
    /// Desktop release builds embed this value as `XIANGQIX_ENTITLEMENT_PUBKEY_HEX`.
    pub fn verifying_key_hex(&self) -> String {
        hex::encode(self.verifying.as_bytes())
    }

    /// Signs a short-lived Ed25519 entitlement lease (`typ = "XQ-ENT"`) so desktop clients
    /// can cryptographically verify paid capabilities (Link auto-play, AI Coach, Live Broadcast).
    pub fn sign_entitlement_lease(
        &self,
        user_id: Uuid,
        session_id: Uuid,
        plan_code: &str,
        plan_expires_at_ms: Option<i64>,
        features: &PlanFeatures,
        now_sec: i64,
    ) -> Result<String, String> {
        let header = JwtHeader {
            alg: "EdDSA".to_string(),
            typ: "XQ-ENT".to_string(),
            kid: self.kid.clone(),
        };
        let claims = EntitlementLeaseClaims {
            iss: self.issuer.clone(),
            sub: user_id,
            sid: session_id,
            plan_code: plan_code.to_string(),
            expires_at: plan_expires_at_ms,
            link_auto_play: features.link_auto_play,
            ai_coach: features.ai_coach,
            ai_coach_daily: features.ai_coach_daily,
            live_broadcast: features.live_broadcast,
            iat: now_sec,
            exp: now_sec.saturating_add(ENTITLEMENT_LEASE_TTL_SEC),
        };

        let header_b64 = URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(&header).map_err(|e| format!("encode lease header: {e}"))?);
        let claims_b64 = URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(&claims).map_err(|e| format!("encode lease claims: {e}"))?);
        let signing_input = format!("{header_b64}.{claims_b64}");
        let sig = self.signing.sign(signing_input.as_bytes());
        let sig_b64 = URL_SAFE_NO_PAD.encode(sig.to_bytes());
        Ok(format!("{signing_input}.{sig_b64}"))
    }

    pub fn verify_entitlement_lease(
        &self,
        token: &str,
        now_sec: i64,
    ) -> Result<EntitlementLeaseClaims, String> {
        let mut parts = token.split('.');
        let header_b64 = parts.next().ok_or("malformed entitlement lease")?;
        let claims_b64 = parts.next().ok_or("malformed entitlement lease")?;
        let sig_b64 = parts.next().ok_or("malformed entitlement lease")?;
        if parts.next().is_some() {
            return Err("malformed entitlement lease".to_string());
        }

        let header_bytes = URL_SAFE_NO_PAD
            .decode(header_b64)
            .map_err(|_| "invalid lease header base64".to_string())?;
        let header: JwtHeader = serde_json::from_slice(&header_bytes)
            .map_err(|_| "invalid lease header json".to_string())?;
        if header.alg != "EdDSA" || header.typ != "XQ-ENT" {
            return Err("unsupported lease alg or typ".to_string());
        }

        let sig_bytes = URL_SAFE_NO_PAD
            .decode(sig_b64)
            .map_err(|_| "invalid lease signature base64".to_string())?;
        let sig_arr: [u8; 64] = sig_bytes
            .try_into()
            .map_err(|_| "invalid Ed25519 signature length".to_string())?;
        let sig = Signature::from_bytes(&sig_arr);

        let signing_input = format!("{header_b64}.{claims_b64}");
        self.verifying
            .verify(signing_input.as_bytes(), &sig)
            .map_err(|_| "invalid entitlement lease signature".to_string())?;

        let claims_bytes = URL_SAFE_NO_PAD
            .decode(claims_b64)
            .map_err(|_| "invalid lease claims base64".to_string())?;
        let claims: EntitlementLeaseClaims = serde_json::from_slice(&claims_bytes)
            .map_err(|_| "invalid lease claims json".to_string())?;

        if claims.iss != self.issuer {
            return Err("invalid entitlement lease issuer".to_string());
        }
        if claims.exp <= now_sec {
            return Err("entitlement lease expired".to_string());
        }
        Ok(claims)
    }
}

/// Mints a 256-bit opaque refresh token (`xqr_...`) and its SHA-256 hash.
pub fn generate_refresh_token() -> (String, [u8; 32]) {
    let mut raw = [0u8; 32];
    OsRng.fill_bytes(&mut raw);
    let token = format!("xqr_{}", URL_SAFE_NO_PAD.encode(raw));
    let hash = hash_refresh_token(&token);
    (token, hash)
}

/// Computes the SHA-256 digest stored in `sessions.refresh_token_hash`.
pub fn hash_refresh_token(raw_token: &str) -> [u8; 32] {
    Sha256::digest(raw_token.as_bytes()).into()
}

/// Computes lowercase hex SHA-256 of arbitrary secret strings (e.g., QR poll secret, OTP).
pub fn sha256_hex(input: &str) -> String {
    hex::encode(Sha256::digest(input.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jwt_sign_and_verify_roundtrip() {
        let seed_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let keys = JwtKeys::from_hex_seed(seed_hex, "xiangqix-server".to_string(), 900).unwrap();
        let uid = Uuid::new_v4();
        let sid = Uuid::new_v4();
        let token = keys.sign_access_token(uid, sid, 1_700_000_000).unwrap();

        let claims = keys.verify_access_token(&token, 1_700_000_100).unwrap();
        assert_eq!(claims.sub, uid);
        assert_eq!(claims.sid, sid);
        assert_eq!(claims.exp, 1_700_000_900);

        // Expired token is rejected.
        assert!(keys.verify_access_token(&token, 1_700_000_900).is_err());

        // Tampered payload is rejected.
        let mut parts: Vec<&str> = token.split('.').collect();
        let tampered_claims = URL_SAFE_NO_PAD.encode(
            format!(
                r#"{{"iss":"xiangqix-server","sub":"{}","sid":"{sid}","iat":1700000000,"exp":1700000900}}"#,
                Uuid::new_v4()
            ),
        );
        parts[1] = &tampered_claims;
        assert!(keys
            .verify_access_token(&parts.join("."), 1_700_000_100)
            .is_err());

        // Wrong issuer key is rejected.
        let other_keys = JwtKeys::from_hex_seed(seed_hex, "other-issuer".to_string(), 900).unwrap();
        assert!(other_keys
            .verify_access_token(&token, 1_700_000_100)
            .is_err());
    }

    #[test]
    fn entitlement_lease_sign_verify_and_type_separation() {
        let seed_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let keys = JwtKeys::from_hex_seed(seed_hex, "xiangqix-server".to_string(), 900).unwrap();
        assert_eq!(keys.verifying_key_hex().len(), 64);

        let uid = Uuid::new_v4();
        let sid = Uuid::new_v4();
        let features = PlanFeatures {
            link_auto_play: true,
            ai_coach: true,
            ai_coach_daily: 150,
            live_broadcast: true,
            ..PlanFeatures::default()
        };
        let lease = keys
            .sign_entitlement_lease(
                uid,
                sid,
                "pro_yearly",
                Some(1_800_000_000_000),
                &features,
                1_700_000_000,
            )
            .unwrap();
        let claims = keys
            .verify_entitlement_lease(&lease, 1_700_000_100)
            .unwrap();
        assert_eq!(claims.sub, uid);
        assert_eq!(claims.sid, sid);
        assert_eq!(claims.plan_code, "pro_yearly");
        assert!(claims.ai_coach);
        assert_eq!(claims.ai_coach_daily, 150);
        assert!(claims.link_auto_play);
        assert!(claims.live_broadcast);

        // Expired lease is rejected.
        assert!(keys
            .verify_entitlement_lease(&lease, 1_700_000_000 + ENTITLEMENT_LEASE_TTL_SEC)
            .is_err());

        // Access token cannot be substituted for an entitlement lease and vice versa.
        let access = keys.sign_access_token(uid, sid, 1_700_000_000).unwrap();
        assert!(keys
            .verify_entitlement_lease(&access, 1_700_000_100)
            .is_err());
        assert!(keys.verify_access_token(&lease, 1_700_000_100).is_err());
    }

    #[test]
    fn refresh_token_hash_is_deterministic() {
        let (tok, h1) = generate_refresh_token();
        assert!(tok.starts_with("xqr_"));
        assert_eq!(h1, hash_refresh_token(&tok));
    }
}
