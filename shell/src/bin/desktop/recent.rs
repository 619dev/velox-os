use super::{Desktop, Page, shell::Item};
use velox_session::{multi, task};

#[derive(Debug, PartialEq)]
pub(super) struct Card {
    pub id: usize,
    pub epoch: u64,
    pub phase: String,
}
impl Desktop {
    pub fn refresh(&mut self) {
        if !multi() || self.overlay != 2 || self.page == Page::Locked {
            return;
        }
        let response = task("list").unwrap_or_default();
        let cards: Vec<Card> = response
            .split_whitespace()
            .skip(2)
            .filter_map(|row| {
                let mut p = row.split(':');
                let id = p.next()?.parse::<usize>().ok()?;
                let epoch = p.next()?.parse().ok()?;
                let phase = p.nth(1)?.to_string();
                (id < 4).then_some(Card { id, epoch, phase })
            })
            .collect();
        if self.cards != cards {
            self.tap = Default::default();
            self.pressed = None;
            self.cards = cards;
            self.dirty = true;
            eprintln!("M6 cards {:?}", self.cards);
        }
    }
    pub fn recents(&self) -> Vec<Item> {
        let (w, h) = self.layout.size();
        let wide = w > h;
        let mut items = vec![];
        for (i, c) in self.cards.iter().enumerate() {
            let x = if wide {
                32 + i as i32 * ((w - 48) / self.cards.len().max(3) as i32)
            } else {
                32
            };
            let y = if wide {
                218.min(h - 452)
            } else if self.cards.len() > 3 {
                176 + i as i32 * 220
            } else {
                268 + i as i32 * 252
            };
            let width = if wide {
                (w - 48) / self.cards.len().max(3) as i32 - 16
            } else {
                w - 64
            };
            items.push(Item {
                id: 100 + c.id,
                label: ["Draft", "Counter", "List", "Web"][c.id],
                x,
                y,
                w: width - 120,
                h: if !wide && self.cards.len() > 3 {
                    204
                } else {
                    220
                },
            });
            items.push(Item {
                id: 110 + c.id,
                label: "×",
                x: x + width - 104,
                y,
                w: 104,
                h: if !wide && self.cards.len() > 3 {
                    204
                } else {
                    220
                },
            });
        }
        items.push(Item {
            id: 1,
            label: "Home",
            x: 32,
            y: h - 216,
            w: w - 64,
            h: 104,
        });
        items
    }
    pub fn choose(&mut self, id: usize) {
        if self.page == Page::Locked {
            return;
        }
        // Ignore a click made on a card that was replaced since pointer-down.
        if self.overlay == 2 {
            let old = self.cards.iter().find(|c| c.id == id % 10).map(|c| c.epoch);
            self.refresh();
            if old.is_none()
                || !self
                    .cards
                    .iter()
                    .any(|c| c.id == id % 10 && Some(c.epoch) == old)
            {
                return;
            }
        }
        if let Some(c) = self.channel.as_ref() {
            c.system_action(id as u32);
        }
    }
}

#[test]
fn card_targets_do_not_overlap() {
    for (w, h) in [(320, 640), (360, 720), (360, 800), (390, 844), (430, 932)] {
        for (width, height) in [(w, h), (h, w)] {
            for n in 0..=4 {
                let d = Desktop {
                    page: Page::Home,
                    overlay: 2,
                    layout: velox_shell::mobile::Layout {
                        width,
                        height,
                        ..Default::default()
                    },
                    cards: (0..n)
                        .map(|id| Card {
                            id,
                            epoch: 5,
                            phase: "Frozen".into(),
                        })
                        .collect(),
                    ..Default::default()
                };
                let items = d.recents();
                assert_eq!(items.len(), n * 2 + 1);
                for (i, a) in items.iter().enumerate() {
                    assert!(a.x >= 32 && a.y >= 176 && a.w >= 96 && a.h >= 96);
                    assert!(a.x + a.w <= 2 * width - 32 && a.y + a.h <= 2 * height - 96);
                    for b in &items[..i] {
                        assert!(a.x >= b.x + b.w + 16 || a.y >= b.y + b.h + 16);
                    }
                }
            }
        }
    }
}
