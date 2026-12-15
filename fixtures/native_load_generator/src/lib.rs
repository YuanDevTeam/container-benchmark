//! Shared generator for native clients, gateway clients and the Linux reference.
#![recursion_limit = "512"]

mod compound_dns;
mod critical_timer;
mod full_client;
mod full_control;
mod full_pacer;
mod full_udp;
mod generator_policy_observation;
mod udp_io;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::run_cli;

#[cfg(any(target_os = "macos", windows, target_os = "android"))]
mod scoped;
#[cfg(any(target_os = "macos", windows, target_os = "android"))]
#[cfg_attr(windows, path = "windows_scope.rs")]
#[cfg_attr(target_os = "android", path = "android_scope.rs")]
mod socket_scope;
#[cfg(target_os = "android")]
pub use scoped::run_android;
#[cfg(any(target_os = "macos", windows))]
pub use scoped::run_cli;

use std::{future::Future, io, pin::Pin, sync::Arc};
use tokio::io::{AsyncRead, AsyncWrite};

trait AsyncReadWrite: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncReadWrite for T {}
type BoxIo = Box<dyn AsyncReadWrite>;
type Dialer =
    Arc<dyn Fn(usize) -> Pin<Box<dyn Future<Output = io::Result<BoxIo>> + Send>> + Send + Sync>;

fn runtime() -> io::Result<tokio::runtime::Runtime> {
    use generator_policy_observation::{FreshOwnedThreadRole, ThreadPolicy, owned_thread_start};
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .on_thread_start(|| {
            owned_thread_start(
                FreshOwnedThreadRole::TokioStartIncludingBlocking,
                ThreadPolicy::Inherit,
            );
        })
        .enable_all()
        .build()
}
