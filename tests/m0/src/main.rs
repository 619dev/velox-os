//! Build-host smoke test only. Never installed in the guest.
fn main() {
    println!(
        "Velox M0: {}-{}",
        std::env::consts::ARCH,
        std::env::consts::OS
    );
}
