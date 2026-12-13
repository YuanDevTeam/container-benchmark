use jni::{
    JNIEnv,
    objects::{JByteArray, JClass},
    sys::{jbyteArray, jlong},
};
use std::{io, ptr, sync::Mutex};
use tokio_util::sync::CancellationToken;

static ACTIVE: Mutex<Option<CancellationToken>> = Mutex::new(None);

#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_yuandevteam_vole_matrix_Generator_cancel(
    _: JNIEnv,
    _: JClass,
) {
    if let Some(token) = ACTIVE.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
        token.cancel();
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_io_github_yuandevteam_vole_matrix_Generator_run(
    mut env: JNIEnv,
    _: JClass,
    input: JByteArray,
    vpn: jlong,
    physical: jlong,
) -> jbyteArray {
    let token = CancellationToken::new();
    {
        let mut active = ACTIVE.lock().unwrap_or_else(|e| e.into_inner());
        if active.is_some() {
            let _ = env.throw_new("java/lang/IllegalStateException", "generator already running");
            return ptr::null_mut();
        }
        *active = Some(token.clone());
    }
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> io::Result<_> {
        let bytes = env.convert_byte_array(input).map_err(io::Error::other)?;
        let manifest = serde_json::from_slice(&bytes)?;
        let report = vole_load_generator::run_android(manifest, vpn as u64, physical as u64, token)?;
        let output = serde_json::to_vec(&report)?;
        env.byte_array_from_slice(&output)
            .map(|array| array.into_raw())
            .map_err(io::Error::other)
    }));
    *ACTIVE.lock().unwrap_or_else(|e| e.into_inner()) = None;
    match result {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(_)) | Err(_) => {
            // Do not put private manifest fragments or credentials in the Android log.
            let _ = env.throw_new("java/io/IOException", "matrix generator failed");
            ptr::null_mut()
        }
    }
}
