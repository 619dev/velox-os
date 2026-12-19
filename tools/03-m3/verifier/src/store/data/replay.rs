//! Test-only substitution. Never give either page the other app's credentials.
use super::*;
use std::sync::Mutex;
type Pair = (String, String);
static CREDENTIALS: Mutex<[Option<Pair>; 2]> = Mutex::new([None, None]);
fn slot(app: &str) -> Check<usize> {
    match app {
        "org.example.motion" => Ok(0),
        "org.example.motionvue" => Ok(1),
        _ => Err(ARG),
    }
}
pub(super) fn record(app: &str, handle: &str, stream: &str) {
    if let (Ok(i), Ok(mut slots)) = (slot(app), CREDENTIALS.lock()) {
        slots[i] = Some((handle.into(), stream.into()))
    }
}
pub(super) fn substitute(app: &str, p: &Value) -> Check<Value> {
    let slots = CREDENTIALS.lock().map_err(|_| OFF)?;
    let (handle, stream) = slots[1 - slot(app)?].as_ref().ok_or("UNAVAILABLE")?;
    let mut params = p.clone();
    if p["handle"] == "test-foreign" {
        params["handle"] = json!(handle)
    }
    if p["stream"] == "test-foreign" {
        params["stream"] = json!(stream)
    }
    Ok(params)
}
