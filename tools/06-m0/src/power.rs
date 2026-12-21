use super::{Battery, Charge};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PowerDecision {
    Ready,
    ClockReversed,
    Stale,
    Missing,
    Invalid,
    Unplugged,
    NotCharging,
    LowCharge,
}

/// Provisional M0 policy. Check the sample clock before interpreting its fields.
pub fn power_decision(battery: &Battery, now: u64) -> PowerDecision {
    match battery.age(now) {
        Err(_) => return PowerDecision::ClockReversed,
        Ok((_, true)) => return PowerDecision::Stale,
        Ok((_, false)) => {}
    }
    match (battery.powered, battery.charge, battery.percent) {
        (None, _, _) | (_, Charge::Unknown, _) | (_, _, None) => PowerDecision::Missing,
        (_, _, Some(101..)) => PowerDecision::Invalid,
        (Some(false), Charge::Charging | Charge::Full, _) => PowerDecision::Invalid,
        (Some(false), _, _) => PowerDecision::Unplugged,
        (_, Charge::Idle | Charge::Discharging, _) => PowerDecision::NotCharging,
        (_, _, Some(0..=49)) => PowerDecision::LowCharge,
        (Some(true), Charge::Charging | Charge::Full, Some(50..=100)) => PowerDecision::Ready,
    }
}

pub fn ready(battery: &Battery, now: u64) -> bool {
    power_decision(battery, now) == PowerDecision::Ready
}
