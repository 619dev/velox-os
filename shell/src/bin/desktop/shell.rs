use super::*;
use std::{fs, path::Path};

const FILE: &str = "/run/velox-ui/preferences";
#[derive(Default, Clone, Copy, Debug, PartialEq)]
pub struct Settings {
    pub night: bool,
    pub buttons: bool,
    pub rotation: bool,
    pub reduce: bool,
    pub font: u8,
}
impl Settings {
    pub fn read(file: &Path) -> Self {
        match fs::read(file).as_deref() {
            Ok([1, n @ 0..=1, b @ 0..=1, r @ 0..=1, m @ 0..=1, f @ 0..=2]) => Self {
                night: *n != 0,
                buttons: *b != 0,
                rotation: *r != 0,
                reduce: *m != 0,
                font: *f,
            },
            _ => Self::default(),
        }
    }
    fn save(self, file: &Path) -> std::io::Result<()> {
        let tmp = file.with_extension("new");
        fs::write(
            &tmp,
            [
                1,
                self.night.into(),
                self.buttons.into(),
                self.rotation.into(),
                self.reduce.into(),
                self.font,
            ],
        )?;
        fs::rename(tmp, file)
    }
    pub fn load() -> Self {
        Self::read(Path::new(FILE))
    }
}
#[derive(Debug)]
pub struct Item {
    pub id: usize,
    pub label: &'static str,
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
}
impl Desktop {
    pub fn configure(&mut self, id: usize) {
        let mut next = self.settings;
        match id {
            10 => next.night = !next.night,
            11 => next.buttons = !next.buttons,
            12 => next.rotation = !next.rotation,
            13 => next.reduce = !next.reduce,
            14 => next.font = (next.font + 1) % 3,
            _ => return,
        }
        if self.channel.is_some() && next.save(Path::new(FILE)).is_err() {
            self.notice = "Save failed";
            eprintln!("Shell save failed");
        } else {
            self.settings = next;
            self.notice = "";
            eprintln!("Shell saved {next:?}");
        }
        self.dirty = true;
    }
    pub fn title(&self) -> &'static str {
        match self.overlay {
            2 => "Recent apps",
            3 => "Controls",
            4 => "Counter",
            5 => "Notifications",
            6 => "Privacy",
            7 => "Device",
            8 => "Applications",
            9 => "Review package",
            10 => "Uninstall",
            11 => "Developer mode",
            _ => match self.page {
                Page::System => "Settings",
                Page::Home => "Velox",
                Page::Locked => "Locked",
            },
        }
    }
    pub fn items(&self) -> Vec<Item> {
        if matches!(self.overlay, 12 | 13) {
            return self.camera_items();
        }
        if velox_session::multi() && self.overlay == 2 {
            return self.recents();
        }
        let s = self.settings;
        let keys = if s.buttons { "Keys on" } else { "Gestures" };
        let theme = if s.night { "Dark theme" } else { "Light theme" };
        let rotate = if s.rotation {
            "Fixed angle"
        } else {
            "Auto rotate"
        };
        let motion = if s.reduce {
            "Less motion"
        } else {
            "Full motion"
        };
        let size = ["Text 100%", "Text 150%", "Text 200%"][s.font as usize];
        let mut rows = match self.overlay {
            2 => vec![(0, "Close"), (1, "Home"), (5, "Controls")],
            3 => vec![
                (4, "Counter info"),
                (11, keys),
                (10, theme),
                (12, rotate),
                (13, motion),
                (15, "Notifications"),
                (0, "Dismiss"),
            ],
            4 => vec![(1, "Home"), (2, "Recent apps"), (0, "Dismiss")],
            5 => vec![
                (16, if self.cleared { "Cleared" } else { "Clear all" }),
                (0, "Close"),
            ],
            6 => vec![(17, "Lock now"), (0, "Back")],
            7 => vec![(0, "Back")],
            _ => match self.page {
                Page::Home if velox_session::multi() => vec![
                    (101, "Counter"),
                    (100, "Draft"),
                    (102, "List"),
                    (2, "Settings"),
                    (3, "Lock"),
                    if Path::new("/etc/velox-camera").exists() {
                        (42, "Camera")
                    } else {
                        (1, "Theme")
                    },
                ],
                Page::Home => vec![
                    (
                        0,
                        if self.busy.is_some() {
                            "Busy"
                        } else if self.retry {
                            "Retry"
                        } else {
                            "Counter"
                        },
                    ),
                    (1, "Theme"),
                    (2, "Settings"),
                    (3, "Lock"),
                ],
                Page::Locked => vec![(0, "Unlock")],
                Page::System => vec![
                    (10, theme),
                    (14, size),
                    (11, keys),
                    (13, motion),
                    (18, "Privacy"),
                    (19, "Device"),
                    (0, "Back"),
                ],
            },
        };
        if self.packages.enabled && self.overlay >= 8 {
            rows = self.packages.rows(self.overlay);
        }
        if self.packages.enabled && self.overlay == 0 && self.page != Page::Locked {
            rows.push((20, "Apps"));
            if self.page == Page::Home && !self.packages.app().is_null() {
                rows.push((29, "VAPP"));
            }
        } else if velox_session::web()
            && self.overlay == 0
            && self.page == Page::Home
            && velox_session::multi()
        {
            rows.push((103, "Web"));
        }
        let (w, h) = self.layout.size();
        let dock = self.overlay == 0 && self.page == Page::Home;
        let wide = w > h;
        let cols = if dock && velox_session::multi() {
            if !wide && s.font > 0 { 2 } else { 3 }
        } else if dock && (w >= 720 && s.font == 0 || wide) {
            4
        } else if wide && rows.len() > 6 {
            3
        } else if dock || wide && rows.len() > 1 {
            2
        } else {
            1
        };
        let count = (rows.len() as i32 + cols - 1) / cols;
        let width = (w - 64 - (cols - 1) * 16) / cols;
        let height = if dock && s.font == 0 && !wide {
            200
        } else {
            104
        };
        let bottom = h - 96;
        let first = bottom - count * (height + 16) + 16;
        rows.drain(..)
            .enumerate()
            .map(|(i, (id, label))| {
                let i = i as i32;
                let (x, y, w) = if self.page == Page::Locked {
                    ((w - 512) / 2, h - 224, 512)
                } else {
                    (
                        32 + i % cols * (width + 16),
                        first + i / cols * (height + 16),
                        width,
                    )
                };
                Item {
                    id,
                    label,
                    x,
                    y,
                    w,
                    h: height,
                }
            })
            .collect()
    }
    pub fn hit_at(&self, (x, y): (i32, i32)) -> Option<usize> {
        self.items()
            .into_iter()
            .find(|i| (i.x..i.x + i.w).contains(&x) && (i.y..i.y + i.h).contains(&y))
            .map(|i| i.id)
    }
    pub fn panel(&mut self, id: usize) -> Result<()> {
        if matches!(id, 15 | 18 | 19) {
            if id != 15 {
                self.saved_focus = self.focus;
            }
            self.focus = None;
        }
        match id {
            10..=14 => self.configure(id),
            15 => self.overlay = 5,
            16 => self.cleared = true,
            17 => self.lock()?,
            18 => self.overlay = 6,
            19 => self.overlay = 7,
            0 if self.overlay >= 6 => {
                self.overlay = 0;
                self.focus = self.saved_focus.take();
            }
            _ => {
                if let Some(c) = &self.channel {
                    c.system_action(id as u32);
                }
            }
        }
        self.dirty = true;
        Ok(())
    }
}
#[test]
fn atomic_settings() {
    let dir = std::env::temp_dir().join(format!("velox-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let file = dir.join("prefs");
    let mut s = Settings {
        night: true,
        font: 2,
        ..Default::default()
    };
    s.save(&file).unwrap();
    assert_eq!(Settings::read(&file), s);
    fs::create_dir(file.with_extension("new")).unwrap();
    s.font = 1;
    assert!(s.save(&file).is_err());
    assert_eq!(Settings::read(&file).font, 2);
    fs::remove_dir_all(dir).unwrap();
}
