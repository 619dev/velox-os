//! Guest-only wire tests. Every engine key waits for the real IME's done.
use super::{editor::*, *};
use std::collections::VecDeque;
use velox_shell::pinyin::*;
#[derive(Default)]
pub struct Suite {
    steps: VecDeque<u32>,
    pub fail: bool,
}
impl Suite {
    pub fn running(&self) -> bool {
        !self.steps.is_empty()
    }
}
impl Counter {
    pub fn exercise(&mut self) {
        let d = &mut self.editor;
        assert!(d.shown && !d.password && d.pre.is_empty());
        for _ in 0..20 {
            let q = &mut d.test.steps;
            q.push_back(SELECT);
            q.extend("gongyuan".bytes().map(u32::from));
            q.extend([
                FIRST + 1,
                EMOJI,
                ENTER,
                BACK,
                900,
                ENTER,
                110,
                105,
                CANCEL,
                901,
                SELECT,
            ]);
            q.extend("nihao".bytes().map(u32::from));
            q.extend([FIRST, EMOJI, ENTER, 902]);
        }
        self.advance();
    }
    pub fn advance(&mut self) {
        if !self.editor.test.running() {
            return;
        }
        while let Some(k) = self.editor.test.steps.pop_front() {
            let d = &self.editor;
            match k {
                900 => assert!(d.field().body == "公元🙂"),
                901 => assert!(d.field().body == "公元🙂\n" && d.pre.is_empty()),
                902 => {
                    assert!(d.field().body == "你好🙂\n" && d.field().cursor == 11);
                    let (_, y) = d.caret(self.layout);
                    assert!(y + 40 <= if self.layout.wide() { 288 } else { 652 });
                }
                SELECT => self.edit(k),
                _ => {
                    self.edit(k);
                    return;
                }
            }
        }
        eprintln!("Draft wire PASS rounds=20 turn={}", self.layout.turn);
    }
}
