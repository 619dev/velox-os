#![forbid(unsafe_code)]
pub const WIDTH: i32 = 720;
pub const HEIGHT: i32 = 1440;
pub const SOCKET: &str = "/run/velox-display/wayland";
pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
