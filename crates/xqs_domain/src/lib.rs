//! Pure domain logic for `xiangqix-server` (entitlements, quotas, and plan features).

pub mod entitlements;

pub use entitlements::{
    check_device_quota, check_game_quota, compute_effective_entitlement, BookChannel,
    EffectiveEntitlement, EntitlementGrant, Plan, PlanFeatures, QuotaError,
};
