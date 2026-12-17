#![forbid(unsafe_code)]
pub const WIDTH: i32 = 720;
pub const HEIGHT: i32 = 1440;
pub const SOCKET: &str = "/run/velox-display/wayland";
pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
pub const APP_SOCKET: &str = "/run/velox-display/counter";
pub mod client;
pub mod mobile;
pub mod pinyin;
pub mod ui;
