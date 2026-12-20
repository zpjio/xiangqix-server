//! Pure entitlement calculation and quota verification logic for `xiangqix-server`.

use std::collections::HashMap;
use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use xq_sync_proto::PlanFeaturesDto;

/// Cloud opening book distribution tier.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BookChannel {
    #[default]
    Base,
    Pro,
}

impl BookChannel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Base => "base",
            Self::Pro => "pro",
        }
    }
}

/// Plan capability flags and numeric limits stored as JSONB in `plans.features`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanFeatures {
    pub max_synced_games: u32,
    pub max_devices: u32,
    pub sync_review: bool,
    pub cloud_book_channel: BookChannel,
    pub vision_daily: u32,
    pub snapshot_days: u32,
    #[serde(default)]
    pub link_auto_play: bool,
    #[serde(default)]
    pub ai_coach: bool,
    #[serde(default)]
    pub ai_coach_daily: u32,
    #[serde(default)]
    pub live_broadcast: bool,
}

impl Default for PlanFeatures {
    fn default() -> Self {
        Self {
            max_synced_games: 200,
            max_devices: 3,
            sync_review: false,
            cloud_book_channel: BookChannel::Base,
            vision_daily: 5,
            snapshot_days: 0,
            link_auto_play: false,
            ai_coach: true,
            ai_coach_daily: 3,
            live_broadcast: false,
        }
    }
}

impl From<&PlanFeatures> for PlanFeaturesDto {
    fn from(value: &PlanFeatures) -> Self {
        Self {
            max_synced_games: value.max_synced_games,
            max_devices: value.max_devices,
            sync_review: value.sync_review,
            cloud_book_channel: value.cloud_book_channel.as_str().to_string(),
            vision_daily: value.vision_daily,
            snapshot_days: value.snapshot_days,
            link_auto_play: value.link_auto_play,
            ai_coach: value.ai_coach,
            ai_coach_daily: value.ai_coach_daily,
            live_broadcast: value.live_broadcast,
        }
    }
}

/// Catalog plan entry loaded from `plans`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Plan {
    pub code: String,
    pub name: String,
    pub features: PlanFeatures,
    pub active: bool,
}

/// Single entitlement grant issued to a user.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntitlementGrant {
    pub plan_code: String,
    pub starts_at: DateTime<Utc>,
    pub ends_at: Option<DateTime<Utc>>,
}

/// Resolved effective plan and combined limits for a user at a given point in time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EffectiveEntitlement {
    pub plan_code: String,
    pub plan_name: String,
    pub expires_at: Option<DateTime<Utc>>,
    pub features: PlanFeatures,
}

/// Quota check failure returned before accepting new synced games or sessions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QuotaError {
    GameLimitExceeded { current_active: u32, limit: u32 },
    DeviceLimitExceeded { current_active: u32, limit: u32 },
}

impl QuotaError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::GameLimitExceeded { .. } => "quota_exceeded",
            Self::DeviceLimitExceeded { .. } => "device_limit",
        }
    }
}

impl fmt::Display for QuotaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::GameLimitExceeded {
                current_active,
                limit,
            } => write!(
                f,
                "active synced games {current_active} would exceed plan limit {limit}"
            ),
            Self::DeviceLimitExceeded {
                current_active,
                limit,
            } => write!(
                f,
                "active logged-in devices {current_active} would exceed plan limit {limit}"
            ),
        }
    }
}

impl std::error::Error for QuotaError {}

/// Computes the user's effective plan by merging the base `free` plan with all active grants.
///
/// When multiple grants are active simultaneously, each feature takes its element-wise maximum.
pub fn compute_effective_entitlement(
    plans: &[Plan],
    grants: &[EntitlementGrant],
    now: DateTime<Utc>,
) -> EffectiveEntitlement {
    let plan_map: HashMap<&str, &Plan> = plans
        .iter()
        .filter(|p| p.active)
        .map(|p| (p.code.as_str(), p))
        .collect();

    let free_plan = plan_map.get("free").copied();
    let mut features = free_plan.map(|p| p.features.clone()).unwrap_or_default();
    let mut display_code = free_plan
        .map(|p| p.code.clone())
        .unwrap_or_else(|| "free".to_string());
    let mut display_name = free_plan
        .map(|p| p.name.clone())
        .unwrap_or_else(|| "免费账号".to_string());

    let mut best_rank: (bool, u32, u32) = (
        features.link_auto_play,
        features.max_synced_games,
        features.max_devices,
    );
    let mut has_paid_grant = false;
    let mut has_lifetime_paid_grant = false;
    let mut latest_paid_end: Option<DateTime<Utc>> = None;

    for grant in grants {
        if grant.starts_at > now {
            continue;
        }
        if let Some(ends_at) = grant.ends_at {
            if ends_at <= now {
                continue;
            }
        }
        let Some(plan) = plan_map.get(grant.plan_code.as_str()).copied() else {
            continue;
        };

        features.max_synced_games = features
            .max_synced_games
            .max(plan.features.max_synced_games);
        features.max_devices = features.max_devices.max(plan.features.max_devices);
        features.sync_review |= plan.features.sync_review;
        features.cloud_book_channel = features
            .cloud_book_channel
            .max(plan.features.cloud_book_channel);
        features.vision_daily = features.vision_daily.max(plan.features.vision_daily);
        features.snapshot_days = features.snapshot_days.max(plan.features.snapshot_days);
        features.link_auto_play |= plan.features.link_auto_play;
        features.ai_coach |= plan.features.ai_coach;
        features.ai_coach_daily = features.ai_coach_daily.max(plan.features.ai_coach_daily);
        features.live_broadcast |= plan.features.live_broadcast;

        if plan.code != "free" {
            has_paid_grant = true;
            let rank = (
                plan.features.link_auto_play,
                plan.features.max_synced_games,
                plan.features.max_devices,
            );
            if rank >= best_rank {
                best_rank = rank;
                display_code = plan.code.clone();
                display_name = plan.name.clone();
            }
            match grant.ends_at {
                None => has_lifetime_paid_grant = true,
                Some(end) => {
                    latest_paid_end = Some(match latest_paid_end {
                        Some(prev) => prev.max(end),
                        None => end,
                    });
                }
            }
        }
    }

    let expires_at = if has_paid_grant && !has_lifetime_paid_grant {
        latest_paid_end
    } else {
        None
    };

    EffectiveEntitlement {
        plan_code: display_code,
        plan_name: display_name,
        expires_at,
        features,
    }
}

/// Checks whether adding `adding_new_active_games` active games stays within `max_synced_games`.
pub fn check_game_quota(
    current_active_games: u32,
    adding_new_active_games: u32,
    features: &PlanFeatures,
) -> Result<(), QuotaError> {
    if adding_new_active_games == 0 {
        return Ok(());
    }
    let projected = current_active_games.saturating_add(adding_new_active_games);
    if projected > features.max_synced_games {
        return Err(QuotaError::GameLimitExceeded {
            current_active: projected,
            limit: features.max_synced_games,
        });
    }
    Ok(())
}

/// Checks whether opening a session stays within `max_devices` (re-logging in on an existing
/// active device session does not consume an extra slot).
pub fn check_device_quota(
    current_active_devices: u32,
    is_existing_device_session: bool,
    features: &PlanFeatures,
) -> Result<(), QuotaError> {
    if is_existing_device_session {
        return Ok(());
    }
    let projected = current_active_devices.saturating_add(1);
    if projected > features.max_devices {
        return Err(QuotaError::DeviceLimitExceeded {
            current_active: projected,
            limit: features.max_devices,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use chrono::Duration;

    use super::*;

    fn default_plans() -> Vec<Plan> {
        vec![
            Plan {
                code: "free".to_string(),
                name: "免费账号".to_string(),
                features: PlanFeatures::default(),
                active: true,
            },
            Plan {
                code: "member".to_string(),
                name: "象棋X Pro".to_string(),
                features: PlanFeatures {
                    max_synced_games: 5_000,
                    max_devices: 5,
                    sync_review: true,
                    cloud_book_channel: BookChannel::Pro,
                    vision_daily: 100,
                    snapshot_days: 30,
                    link_auto_play: false,
                    ai_coach: true,
                    ai_coach_daily: 50,
                    live_broadcast: false,
                },
                active: true,
            },
            Plan {
                code: "member_yearly".to_string(),
                name: "象棋X Pro 年卡/终身".to_string(),
                features: PlanFeatures {
                    max_synced_games: 5_000,
                    max_devices: 5,
                    sync_review: true,
                    cloud_book_channel: BookChannel::Pro,
                    vision_daily: 100,
                    snapshot_days: 30,
                    link_auto_play: true,
                    ai_coach: true,
                    ai_coach_daily: 150,
                    live_broadcast: true,
                },
                active: true,
            },
        ]
    }

    #[test]
    fn defaults_to_free_when_no_or_expired_grants() {
        let now = Utc::now();
        let expired = EntitlementGrant {
            plan_code: "member".to_string(),
            starts_at: now - Duration::days(30),
            ends_at: Some(now - Duration::seconds(1)),
        };
        let eff = compute_effective_entitlement(&default_plans(), &[expired], now);
        assert_eq!(eff.plan_code, "free");
        assert_eq!(eff.features.max_synced_games, 200);
        assert_eq!(eff.features.max_devices, 3);
        assert!(!eff.features.sync_review);
        assert_eq!(eff.features.cloud_book_channel, BookChannel::Base);
        assert_eq!(eff.expires_at, None);
    }

    #[test]
    fn active_member_grant_elevates_features_and_tracks_latest_expiry() {
        let now = Utc::now();
        let g1 = EntitlementGrant {
            plan_code: "member".to_string(),
            starts_at: now - Duration::days(1),
            ends_at: Some(now + Duration::days(10)),
        };
        let g2 = EntitlementGrant {
            plan_code: "member".to_string(),
            starts_at: now - Duration::hours(1),
            ends_at: Some(now + Duration::days(40)),
        };
        let eff = compute_effective_entitlement(&default_plans(), &[g1, g2.clone()], now);
        assert_eq!(eff.plan_code, "member");
        assert_eq!(eff.features.max_synced_games, 5_000);
        assert_eq!(eff.features.max_devices, 5);
        assert!(eff.features.sync_review);
        assert!(!eff.features.link_auto_play);
        assert_eq!(eff.features.cloud_book_channel, BookChannel::Pro);
        assert_eq!(eff.expires_at, g2.ends_at);
    }

    #[test]
    fn yearly_grant_unlocks_link_auto_play_and_outranks_monthly() {
        let now = Utc::now();
        let monthly = EntitlementGrant {
            plan_code: "member".to_string(),
            starts_at: now - Duration::days(1),
            ends_at: Some(now + Duration::days(30)),
        };
        let yearly = EntitlementGrant {
            plan_code: "member_yearly".to_string(),
            starts_at: now - Duration::hours(1),
            ends_at: Some(now + Duration::days(366)),
        };
        let eff = compute_effective_entitlement(&default_plans(), &[monthly, yearly.clone()], now);
        assert_eq!(eff.plan_code, "member_yearly");
        assert!(eff.features.link_auto_play);
        assert_eq!(eff.features.max_synced_games, 5_000);
        assert_eq!(eff.features.max_devices, 5);
        assert_eq!(eff.expires_at, yearly.ends_at);
    }

    #[test]
    fn quota_checks_enforce_bounds_and_allow_existing_device() {
        let free = PlanFeatures::default();
        assert!(check_game_quota(199, 1, &free).is_ok());
        assert_eq!(
            check_game_quota(200, 1, &free).unwrap_err().code(),
            "quota_exceeded"
        );
        // Existing updates / deletions add 0 new active games and always pass.
        assert!(check_game_quota(250, 0, &free).is_ok());

        assert!(check_device_quota(2, false, &free).is_ok());
        assert_eq!(
            check_device_quota(3, false, &free).unwrap_err().code(),
            "device_limit"
        );
        assert!(check_device_quota(3, true, &free).is_ok());
    }
}
