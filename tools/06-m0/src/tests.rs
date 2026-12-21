use super::*;
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Value, json};

const IMAGE: &[u8] = b"synthetic slot image";

fn power() -> Battery {
    Battery::parse(Some("50"), Some("1"), Some("Charging"), SECOND).unwrap()
}

fn healthy() -> Health {
    Health {
        data_writable: true,
        services_ready: true,
        shell_visible: true,
        input_ready: true,
    }
}

fn model() -> Model {
    Model::new(
        SigningKey::from_bytes(&[1; 32]).verifying_key(),
        64,
        Slot::A,
        1,
    )
}

fn manifest() -> Value {
    json!({"kind":"velox-system-lab-v1", "target":"qemu-arm64", "version":2,
           "bytes": IMAGE.len(), "sha256": Sha256::digest(IMAGE)[..]})
}

fn stage(m: &mut Model, doc: Value) -> Result<(), Reject> {
    let body = doc.to_string();
    let signature = SigningKey::from_bytes(&[1; 32]).sign(body.as_bytes());
    m.stage(body.as_bytes(), &signature, IMAGE, &power(), SECOND)
}

#[test]
fn power_boundary_and_staleness() {
    let mut b = power();
    assert!(ready(&b, 31 * SECOND));
    assert!(!ready(&b, 31 * SECOND + 1));
    assert!(!ready(&b, 0));
    for percent in [None, Some(49), Some(101)] {
        b.percent = percent;
        assert!(!ready(&b, SECOND));
    }
    b = power();
    for flag in [None, Some(false)] {
        b.powered = flag;
        assert!(!ready(&b, SECOND));
    }
    b = power();
    for state in [Charge::Discharging, Charge::Unknown, Charge::Idle] {
        b.charge = state;
        assert!(!ready(&b, SECOND));
    }
}

#[test]
fn rejection_leaves_confirmed_slot_intact() {
    let mut m = model();
    let original = m.next_boot();
    for (name, value, expected) in [
        ("kind", json!("vapp"), Reject::Target),
        ("target", json!("other"), Reject::Target),
        ("version", json!(0), Reject::Version),
        ("version", json!(1), Reject::Version),
        ("bytes", json!(42), Reject::Size),
        ("sha256", json!([0u8; 32].to_vec()), Reject::Content),
        ("unknown", json!(1), Reject::Manifest),
    ] {
        let mut doc = manifest();
        doc[name] = value;
        assert_eq!(stage(&mut m, doc), Err(expected));
        assert_eq!(m.next_boot(), original);
        assert!(m.inactive_image.is_empty());
    }
    m.capacity = IMAGE.len() as u64 - 1;
    assert_eq!(stage(&mut m, manifest()), Err(Reject::Size));
}

#[test]
fn reject_other_key_changed_manifest_or_missing_power() {
    let mut m = model();
    let body = manifest().to_string();
    let wrong = SigningKey::from_bytes(&[2; 32]).sign(body.as_bytes());
    assert_eq!(
        m.stage(body.as_bytes(), &wrong, IMAGE, &power(), SECOND),
        Err(Reject::Signature)
    );
    let sig = SigningKey::from_bytes(&[1; 32]).sign(body.as_bytes());
    assert_eq!(
        m.stage(format!("{body} ").as_bytes(), &sig, IMAGE, &power(), SECOND),
        Err(Reject::Signature)
    );
    assert_eq!(
        m.stage(body.as_bytes(), &sig, IMAGE, &power(), 32 * SECOND),
        Err(Reject::Power)
    );
    assert!(m.trial.is_none());
}

#[test]
fn corrupted_readback_falls_back() {
    let mut m = model();
    let original = m.next_boot();
    stage(&mut m, manifest()).unwrap();
    m.inactive_image[0] ^= 1;
    assert_eq!(m.next_boot(), original);
}

#[test]
fn only_current_healthy_trial_can_commit() {
    let mut m = model();
    stage(&mut m, manifest()).unwrap();
    assert_eq!(stage(&mut m, manifest()), Err(Reject::Busy));
    let first = m.next_boot();
    for i in 0..4 {
        let mut h = healthy();
        match i {
            0 => h.data_writable = false,
            1 => h.services_ready = false,
            2 => h.shell_visible = false,
            _ => h.input_ready = false,
        }
        assert_eq!(m.confirm(first, h), Err(Reject::Boot));
    }
    let second = m.next_boot();
    assert_eq!(m.confirm(first, healthy()), Err(Reject::Boot));
    m.confirm(second, healthy()).unwrap();
    assert_eq!(m.next_boot().slot, Slot::B);
    assert_eq!(stage(&mut m, manifest()), Err(Reject::Version));
    let mut doc = manifest();
    doc["version"] = json!(3);
    stage(&mut m, doc).unwrap();
    assert_eq!(m.next_boot().slot, Slot::A);
}

#[test]
fn two_failed_trials_roll_back_and_invalidate_old_receipts() {
    let mut m = model();
    let original = m.next_boot();
    stage(&mut m, manifest()).unwrap();
    let stale = m.next_boot();
    assert_eq!(m.next_boot().attempt, 2);
    assert_eq!(m.next_boot(), original);
    stage(&mut m, manifest()).unwrap();
    let current = m.next_boot();
    assert_eq!(m.confirm(stale, healthy()), Err(Reject::Boot));
    m.confirm(current, healthy()).unwrap();
}

#[test]
fn power_transitions_require_fresh_consistent_measurements() {
    use PowerDecision::*;
    let mut sample = power();
    assert_eq!(power_decision(&sample, 0), ClockReversed);
    assert_eq!(power_decision(&sample, SECOND), Ready);
    sample.powered = Some(false);
    assert_eq!(power_decision(&sample, SECOND), Invalid);
    sample.charge = Charge::Discharging;
    assert_eq!(power_decision(&sample, SECOND), Unplugged);
    sample.powered = Some(true);
    assert_eq!(power_decision(&sample, SECOND), NotCharging);
    sample.charge = Charge::Charging;
    sample.percent = Some(49);
    assert_eq!(power_decision(&sample, SECOND), LowCharge);
    sample.percent = None;
    assert_eq!(power_decision(&sample, SECOND), Missing);
    sample.percent = Some(100);
    sample.charge = Charge::Full;
    assert_eq!(power_decision(&sample, 32 * SECOND), Stale);
    sample.at = 32 * SECOND;
    assert_eq!(power_decision(&sample, sample.at), Ready);
}

#[test]
fn corruption_after_trial_cannot_be_confirmed() {
    let mut m = model();
    let original = m.next_boot();
    stage(&mut m, manifest()).unwrap();
    let boot = m.next_boot();
    m.inactive_image.pop();
    assert_eq!(m.confirm(boot, healthy()), Err(Reject::Boot));
    assert_eq!(m.next_boot(), original);
}
