// Synthetic read-only endpoint, with Android Binder identity supplied by the stub.
#[no_mangle]
pub extern "system" fn Java_org_velox_lab_Server_query(
    _env: *mut (), _class: *mut (), same_signer: u8, field: i32,
) -> i32 {
    match (same_signer, field) {
        (1, 0) => 73,
        _ => -1,
    }
}
