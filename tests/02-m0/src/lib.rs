//! Executable M0 contract examples. The compositor owns the binding, never the IME.
#![forbid(unsafe_code)]
#[cfg(test)]
mod tests {
    #[derive(Clone, Copy, PartialEq, Eq)]
    struct Binding {
        instance: u64,
        surface: u32,
        field: u32,
        generation: u64,
        done: u32,
    }

    fn accept(
        active: &mut Option<Binding>,
        origin: Binding,
        trusted: bool,
        text: &str,
        cursor: usize,
    ) -> bool {
        if !trusted || *active != Some(origin) || !text.is_char_boundary(cursor) {
            return false;
        }
        // Consume the pending batch. A new done must arm the next one.
        *active = None;
        true
    }

    #[test]
    fn chinese_batch_is_focus_bound_and_consumed_once() {
        let current = Binding {
            instance: 4,
            surface: 7,
            field: 1,
            generation: 3,
            done: 9,
        };
        let mut active = Some(current);
        for stale in [
            Binding {
                instance: 3,
                ..current
            },
            Binding {
                surface: 6,
                ..current
            },
            Binding {
                field: 2,
                ..current
            },
            Binding {
                generation: 2,
                ..current
            },
            Binding { done: 8, ..current },
        ] {
            assert!(!accept(&mut active, stale, true, "公园", 6));
        }
        assert!(!accept(&mut active, current, false, "公园", 6));
        assert!(!accept(&mut active, current, true, "公园", 1));
        assert!(accept(&mut active, current, true, "公园", 6));
        assert!(!accept(&mut active, current, true, "公园", 6));
    }
}
