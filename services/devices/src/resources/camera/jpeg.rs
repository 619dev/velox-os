//! Only fresh RGB pixels reach the encoder. No device metadata is copied.
use super::Outcome;
use std::ffi::c_void;
type Handle = *mut c_void;

pub fn encode(rgb: &[u8], w: i32, h: i32) -> Outcome<Vec<u8>> {
    if !matches!((w, h), (640, 480) | (480, 640)) || rgb.len() != 640 * 480 * 3 {
        return Err("Invalid");
    }
    // SAFETY: libturbojpeg v0 ABI; load lazily so missing codec fails closed.
    unsafe {
        let lib = libc::dlopen(c"libturbojpeg.so.0".as_ptr(), libc::RTLD_NOW);
        if lib.is_null() {
            return Err("Codec");
        }
        let result = (|| {
            macro_rules! symbol {
                ($name:expr,$ty:ty) => {{
                    let p = libc::dlsym(lib, $name.as_ptr());
                    if p.is_null() {
                        return Err("Codec");
                    }
                    std::mem::transmute::<Handle, $ty>(p)
                }};
            }
            let init = symbol!(c"tjInitCompress", unsafe extern "C" fn() -> Handle);
            let compress = symbol!(
                c"tjCompress2",
                unsafe extern "C" fn(
                    Handle,
                    *const u8,
                    i32,
                    i32,
                    i32,
                    i32,
                    *mut *mut u8,
                    *mut libc::c_ulong,
                    i32,
                    i32,
                    i32,
                ) -> i32
            );
            let destroy = symbol!(c"tjDestroy", unsafe extern "C" fn(Handle) -> i32);
            let free = symbol!(c"tjFree", unsafe extern "C" fn(*mut u8));
            let ctx = init();
            if ctx.is_null() {
                return Err("Codec");
            }
            let mut data = std::ptr::null_mut();
            let mut len = 0;
            let rc = compress(ctx, rgb.as_ptr(), w, 0, h, 0, &mut data, &mut len, 0, 90, 0);
            let result = if rc == 0 && !data.is_null() && (1..=4194304).contains(&len) {
                Ok(std::slice::from_raw_parts(data, len as usize).to_vec())
            } else {
                Err("Codec")
            };
            if !data.is_null() {
                free(data)
            }
            destroy(ctx);
            result
        })();
        libc::dlclose(lib);
        result
    }
}
