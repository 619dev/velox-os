#![forbid(unsafe_code)]
use std::os::{fd::AsFd, unix::net::UnixStream};
use velox_shell::{Result, mobile::client::velox_layout_v1 as wire, pinyin::*};
use wayland_client::{
    Connection, Dispatch, QueueHandle, delegate_noop,
    protocol::{wl_registry, wl_seat},
};
use wayland_protocols_misc::zwp_input_method_v2::client::{
    zwp_input_method_manager_v2 as manager, zwp_input_method_v2 as method,
};
#[derive(Default)]
struct Ime {
    manager: Option<manager::ZwpInputMethodManagerV2>,
    seat: Option<wl_seat::WlSeat>,
    engine: Engine,
    seq: u32,
    active: bool,
    key: Option<(u32, u32)>,
}
impl Dispatch<wl_registry::WlRegistry, ()> for Ime {
    fn event(
        s: &mut Self,
        r: &wl_registry::WlRegistry,
        e: wl_registry::Event,
        _: &(),
        _: &Connection,
        q: &QueueHandle<Self>,
    ) {
        if let wl_registry::Event::Global {
            name, interface, ..
        } = e
        {
            match interface.as_str() {
                "wl_seat" => s.seat = Some(r.bind(name, 1, q, ())),
                "velox_layout_v1" => {
                    r.bind::<wire::VeloxLayoutV1, _, _>(name, 1, q, ());
                }
                "zwp_input_method_manager_v2" => s.manager = Some(r.bind(name, 1, q, ())),
                _ => {}
            }
        }
    }
}
delegate_noop!(Ime: ignore wl_seat::WlSeat);
delegate_noop!(Ime: ignore manager::ZwpInputMethodManagerV2);
impl Dispatch<wire::VeloxLayoutV1, ()> for Ime {
    fn event(
        s: &mut Self,
        _: &wire::VeloxLayoutV1,
        e: wire::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        if let wire::Event::Navigate { action, serial } = e {
            s.key = Some((action, serial));
        }
    }
}
impl Dispatch<method::ZwpInputMethodV2, ()> for Ime {
    fn event(
        s: &mut Self,
        m: &method::ZwpInputMethodV2,
        e: method::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        match e {
            method::Event::Activate | method::Event::Deactivate => {
                s.engine = Engine::default();
                s.key = None;
                s.active = matches!(e, method::Event::Activate);
            }
            method::Event::Done => {
                s.seq = s.seq.wrapping_add(1);
                if let Some((k, before)) = s.key.take().filter(|_| s.active) {
                    if k == BACK && s.engine.pre.is_empty() && before > 0 {
                        m.delete_surrounding_text(before, 0);
                    }
                    if let Some(value) = s.engine.key(k) {
                        m.commit_string(value);
                    }
                    let n = s.engine.pre.len() as i32;
                    m.set_preedit_string(s.engine.pre.clone(), n, n);
                    m.commit(s.seq);
                    #[cfg(feature = "touch-test")]
                    if k == CANCEL {
                        m.commit_string("STALE_GUARD".into());
                        m.commit(s.seq);
                    }
                }
            }
            _ => {}
        }
    }
}
fn main() -> Result<()> {
    let fd = std::io::stdin().as_fd().try_clone_to_owned()?;
    let conn = Connection::from_socket(UnixStream::from(fd))?;
    let mut queue = conn.new_event_queue();
    let q = queue.handle();
    let mut ime = Ime::default();
    conn.display().get_registry(&q, ());
    queue.roundtrip(&mut ime)?;
    let _method = ime
        .manager
        .as_ref()
        .ok_or("missing manager")?
        .get_input_method(ime.seat.as_ref().ok_or("missing seat")?, &q, ());
    loop {
        queue.blocking_dispatch(&mut ime)?;
    }
}
