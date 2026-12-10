//! Real-TUN Linux socket adapter for the common full workload.
#![cfg(target_os = "linux")]
#![recursion_limit = "512"]

#[path = "../../shared/compound_dns.rs"]
mod compound_dns;
#[path = "../../shared/critical_timer.rs"]
mod critical_timer;
#[path = "../../shared/full_client.rs"]
mod full_client;
#[path = "../../shared/full_control.rs"]
mod full_control;
#[path = "../../shared/full_pacer.rs"]
mod full_pacer;
#[path = "../../shared/full_udp.rs"]
mod full_udp;
#[path = "../../shared/generator_policy_observation.rs"]
mod generator_policy_observation;
mod udp_io;

use full_control::ControlDialer;
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    future::Future,
    io,
    net::{Ipv4Addr, SocketAddr},
    os::fd::RawFd,
    os::unix::fs::OpenOptionsExt,
    path::PathBuf,
    pin::Pin,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
};
use tokio_util::sync::CancellationToken;

trait AsyncReadWrite: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncReadWrite for T {}
type BoxIo = Box<dyn AsyncReadWrite>;
type Dialer =
    Arc<dyn Fn(usize) -> Pin<Box<dyn Future<Output = io::Result<BoxIo>> + Send>> + Send + Sync>;

const CLIENT: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 2);
const TCP_RECEIPT_LIMIT: usize = 64;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    Reference,
    Vole,
}

impl Role {
    fn receipt(self, manifest: &Value) -> Value {
        let mut receipt = json!({
            "schemaVersion": 1,
            "processingMode": manifest["mode"],
            "udpApplicable": manifest["fullWorkload"]["udpApplicable"],
            "packetPath": "linux-real-tun",
            "fixtureClientIPv4": CLIENT.to_string(),
        });
        match self {
            Self::Reference => {
                receipt["referenceClient"] = json!("mihomo");
                receipt["referenceMeasurementPolicy"] =
                    manifest["referenceMeasurementPolicy"].clone();
                receipt["referenceForProcessingMode"] =
                    manifest["referenceForProcessingMode"].clone();
                receipt["referenceDriverRunID"] = manifest["runID"].clone();
                receipt["declaredOriginServerRunIDs"] =
                    manifest["declaredOriginServerRunIDs"].clone();
                receipt["samePlatform"] = json!(false);
                receipt["numerator"] = json!(
                    "actual received application payload; no content verification or JS processing cost"
                );
                receipt["representationDifference"] = json!(
                    "kernel TCP/UDP sockets in isolated Linux namespace, stock Mihomo Mips raw-IP TUN; Mac uses userspace client stack and Darwin frames"
                );
            }
            Self::Vole => {
                receipt["executionDriver"] = json!("linux-vole");
                receipt["client"] = json!("vole");
                receipt["runID"] = manifest["runID"].clone();
            }
        }
        receipt
    }
}

#[derive(Default)]
struct TcpReceipts {
    rows: Vec<Value>,
    observed: u64,
}

impl TcpReceipts {
    fn record(&mut self, flow: usize, local: SocketAddr, remote: SocketAddr) {
        self.observed += 1;
        if self.rows.len() < TCP_RECEIPT_LIMIT {
            self.rows.push(json!({"flow":flow,"actualLocalAddress":local.to_string(),"actualRemoteAddress":remote.to_string()}));
        }
    }
}

fn input(path: &PathBuf) -> io::Result<(Value, Role)> {
    let metadata = std::fs::symlink_metadata(path)?;
    if !metadata.is_file() || metadata.len() > 4 * 1024 * 1024 {
        return Err(io::Error::other(
            "Linux workload manifest must be bounded regular JSON",
        ));
    }
    let value: Value = serde_json::from_slice(&std::fs::read(path)?)?;
    if full_client::linux_vole_manifest(&value)
        && value["workloadVersion"] == full_client::WORKLOAD_VERSION
    {
        return Ok((value, Role::Vole));
    }
    if value
        .get("referenceMeasurementPolicy")
        .is_some_and(|policy| policy.as_str() != Some(crate::full_client::RAW_REFERENCE_POLICY))
    {
        return Err(io::Error::other("unknown reference measurement policy"));
    }
    if !cfg!(feature = "linux-reference")
        || value.get("executionDriver").is_some()
        || value["mode"] != "off"
        || value["workloadVersion"] != full_client::WORKLOAD_VERSION
        || value["referenceClient"] != "mihomo"
        || !matches!(
            value["referenceForProcessingMode"].as_str(),
            Some("js" | "mixed")
        )
        || value["path"] != "linux-real-tun"
        || value["fixtureClientIPv4"] != "198.18.0.2"
        || value["generatorThreadPolicy"] != "inherit"
        || value["generatorTimerBackend"] != "ordinary"
        || value["generatorTimerScheduling"] != "qos"
    {
        return Err(io::Error::other(
            "Linux workload manifest does not match the compiled client role",
        ));
    }
    Ok((value, Role::Reference))
}

fn origin_control(manifest: &Value, role: Role) -> io::Result<Option<ControlDialer>> {
    let uses_docker_carrier = manifest["referenceControlCarrier"] == "docker-netns-fd";
    if role == Role::Reference && !uses_docker_carrier {
        return Ok(None);
    }
    let origins = manifest["origins"]
        .as_array()
        .filter(|rows| rows.len() == 2)
        .ok_or_else(|| io::Error::other("two owned origin management endpoints required"))?;
    let endpoints = origins
        .iter()
        .map(|origin| {
            origin["controlAddress"]
                .as_str()
                .and_then(|value| value.parse::<SocketAddr>().ok())
                .filter(|address| {
                    matches!(address, SocketAddr::V4(value) if value.ip().is_private())
                        && address.port() >= 1024
                })
                .ok_or_else(|| io::Error::other("invalid owned origin management endpoint"))
        })
        .collect::<io::Result<BTreeSet<_>>>()?;
    if endpoints.len() != 2 {
        return Err(io::Error::other(
            "origin management endpoints must be distinct",
        ));
    }
    let native_namespace = if uses_docker_carrier {
        let fd = std::env::var("BENCHMARK_ORIGIN_NETWORK_FD")
            .ok()
            .and_then(|value| value.parse::<RawFd>().ok())
            .filter(|fd| *fd >= 3)
            .ok_or_else(|| io::Error::other("missing owned Docker management namespace"))?;
        let carrier = std::fs::read_link(format!("/proc/self/fd/{fd}"))?;
        if !carrier.to_string_lossy().starts_with("net:[")
            || carrier != std::fs::read_link("/proc/1/ns/net")?
            || carrier == std::fs::read_link("/proc/self/ns/net")?
        {
            return Err(io::Error::other(
                "invalid owned Docker management namespace",
            ));
        }
        Some(fd)
    } else {
        None
    };
    Ok(Some(Arc::new(move |destination| {
        let allowed = endpoints.contains(&destination);
        Box::pin(async move {
            if !allowed {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "origin management socket is outside the owned endpoints",
                ));
            }
            let stream = match native_namespace {
                Some(fd) => native_origin_socket(fd, destination).await?,
                None => TcpStream::connect(destination).await?,
            };
            let local = stream.local_addr()?;
            if !matches!(local, SocketAddr::V4(value) if value.ip().is_private() && *value.ip() != CLIENT)
                || stream.peer_addr()? != destination
            {
                return Err(io::Error::other(
                    "origin management escaped the physical bypass",
                ));
            }
            Ok(stream)
        })
    })))
}

async fn native_origin_socket(fd: RawFd, destination: SocketAddr) -> io::Result<TcpStream> {
    let stream = tokio::task::spawn_blocking(move || {
        // A short-lived thread owns the namespace switch. Tokio workers remain
        // in the client network namespace; only this management socket leaves it.
        std::thread::Builder::new()
            .spawn(move || {
                if unsafe { libc::setns(fd, libc::CLONE_NEWNET) } != 0 {
                    return Err(io::Error::last_os_error());
                }
                std::net::TcpStream::connect_timeout(&destination, Duration::from_secs(3))
            })?
            .join()
            .map_err(|_| io::Error::other("WSL management socket owner failed"))?
    })
    .await
    .map_err(io::Error::other)??;
    stream.set_nonblocking(true)?;
    TcpStream::from_std(stream)
}

async fn execute(manifest: &Value, role: Role) -> io::Result<Value> {
    let flows = manifest["fullFlows"]
        .as_array()
        .filter(|rows| rows.len() == 64)
        .ok_or_else(|| io::Error::other("ordered 64 flows required"))?;
    let targets = manifest["targets"]
        .as_array()
        .filter(|rows| rows.len() == 6)
        .ok_or_else(|| io::Error::other("six branch targets required"))?;
    let mut destinations = Vec::new();
    let mut udp_ports = Vec::new();
    for (index, flow) in flows.iter().enumerate() {
        if flow["flow"].as_u64() != Some(index as u64) {
            return Err(io::Error::other("flow order changed"));
        }
        if flow["family"] == "udp" {
            destinations.push(None);
            udp_ports.push(54000 + index as u16);
            continue;
        }
        let target = targets
            .get(
                flow["targetIndex"]
                    .as_u64()
                    .ok_or_else(|| io::Error::other("target index missing"))?
                    as usize,
            )
            .ok_or_else(|| io::Error::other("target index outside plan"))?;
        let ip: Ipv4Addr = target["ipv4"]
            .as_str()
            .unwrap_or("")
            .parse()
            .map_err(|_| io::Error::other("target IP invalid"))?;
        let port = u16::try_from(target["port"].as_u64().unwrap_or(0))
            .map_err(|_| io::Error::other("target port invalid"))?;
        destinations.push(Some(SocketAddr::from((ip, port))));
    }
    let control_dialer = origin_control(manifest, role)?;
    let mut report = role.receipt(manifest);
    let destinations = Arc::new(destinations);
    let tcp_records = Arc::new(Mutex::new(TcpReceipts::default()));
    let records = tcp_records.clone();
    let dialer: Dialer = Arc::new(move |flow| {
        let destination = destinations.get(flow).copied().flatten();
        let records = records.clone();
        Box::pin(async move {
            let destination = destination
                .ok_or_else(|| io::Error::other("TCP dialer received a non-HTTP flow"))?;
            let socket = tokio::net::TcpSocket::new_v4()?;
            socket.bind(SocketAddr::from((CLIENT, 0)))?;
            let stream = socket.connect(destination).await?;
            let local = stream.local_addr()?;
            let remote = stream.peer_addr()?;
            if local.ip() != CLIENT || remote != destination {
                return Err(io::Error::other("native TCP tuple changed"));
            }
            records
                .lock()
                .map_err(|_| io::Error::other("native TCP receipt owner poisoned"))?
                .record(flow, local, remote);
            Ok(Box::new(stream) as BoxIo)
        })
    });
    let (dns, dns_owner) = udp_io::Owner::bind(CLIENT, &[53000]).await?;
    let (business, business_owner) = if udp_ports.is_empty() {
        (None, None)
    } else {
        match udp_io::Owner::bind_for_measurement(
            CLIENT,
            &udp_ports,
            manifest["referenceMeasurementPolicy"] == crate::full_client::RAW_REFERENCE_POLICY,
        )
        .await
        {
            Ok((io, owner)) => (Some(io), Some(owner)),
            Err(error) => {
                drop(dns);
                let receipt = dns_owner.finish().await;
                report["driver"] = Value::Null;
                report["error"] = json!(error.to_string());
                report["nativeIO"] = json!({"joined":receipt["joined"],
                    "signalTaskJoined":true,"signalTaskNotStarted":true,"dns":receipt});
                return Ok(report);
            }
        }
    };
    let stop = CancellationToken::new();
    let signal_stop = stop.clone();
    let signal = tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            signal_stop.cancel();
        }
    });
    let result = full_client::run(
        manifest,
        dialer,
        stop.clone(),
        Some(dns),
        business,
        control_dialer,
    )
    .await;
    stop.cancel();
    signal.abort();
    let signal_joined = match signal.await {
        Ok(()) => true,
        Err(error) => error.is_cancelled(),
    };
    let dns_receipt = dns_owner.finish().await;
    let business_receipt = match business_owner {
        Some(owner) => owner.finish().await,
        None => {
            json!({"joined":true,"allSocketOwnersReleased":true,"socketsClosedByUniqueOwnerDrop":true,"notApplicable":true})
        }
    };
    let udp_joined = dns_receipt["joined"] == true
        && dns_receipt["allSocketOwnersReleased"] == true
        && business_receipt["joined"] == true
        && business_receipt["allSocketOwnersReleased"] == true;
    let (mut driver, error) = match result {
        Ok(value) => (value, None),
        Err(error) => (Value::Null, Some(error.to_string())),
    };
    if manifest["referenceMeasurementPolicy"] == crate::full_client::RAW_REFERENCE_POLICY {
        if let Some(raw) = business_receipt["rawIOFlows"].as_array() {
            for key in ["udpSendFlows", "udpReceiver"] {
                let rows = if key == "udpReceiver" {
                    driver.get_mut(key).and_then(|value| value.get_mut("flows"))
                } else {
                    driver.get_mut(key)
                };
                if let Some(rows) = rows.and_then(Value::as_array_mut) {
                    for row in rows {
                        if let Some(actual) =
                            raw.iter().find(|actual| actual["flow"] == row["flow"])
                        {
                            row["rawIO"] = actual["rawIO"].clone();
                            row["contentChecked"] = json!(false);
                        }
                    }
                }
            }
        }
    }
    let tcp = tcp_records
        .lock()
        .map_err(|_| io::Error::other("native TCP receipt owner poisoned"))?;
    report["driver"] = driver;
    report["error"] = json!(error);
    report["nativeIO"] = json!({"tcp":tcp.rows,
        "tcpConnectionsObserved":tcp.observed,"tcpReceiptsOmitted":tcp.observed-tcp.rows.len() as u64,
        "dns":dns_receipt,"businessUDP":business_receipt,"joined":udp_joined,"signalTaskJoined":signal_joined});
    Ok(report)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    if std::env::var("BENCHMARK_ISOLATED").as_deref() != Ok("1") {
        return Err("requires an owned Linux guest".into());
    }
    let arguments: Vec<_> = std::env::args_os().skip(1).collect();
    if arguments.len() != 2 {
        return Err(concat!("usage: ", env!("CARGO_BIN_NAME"), " MANIFEST OUTPUT").into());
    }
    let (manifest, role) = input(&PathBuf::from(&arguments[0]))?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .on_thread_start(|| {
            generator_policy_observation::owned_thread_start(
                generator_policy_observation::FreshOwnedThreadRole::TokioStartIncludingBlocking,
                generator_policy_observation::ThreadPolicy::Inherit,
            )
        })
        .build()?;
    let result = runtime.block_on(execute(&manifest, role));
    runtime.shutdown_timeout(std::time::Duration::from_secs(5));
    let mut value = result?;
    value["generatorPolicy"] =
        generator_policy_observation::snapshot(generator_policy_observation::ThreadPolicy::Inherit);
    let bytes = serde_json::to_vec_pretty(&value)?;
    if bytes.len() > 8 * 1024 * 1024 {
        return Err("Linux workload result exceeded its bound".into());
    }
    use std::io::Write;
    let mut output = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(PathBuf::from(&arguments[1]))?;
    output.write_all(&bytes)?;
    output.write_all(b"\n")?;
    output.sync_all()?;
    if value["error"].is_null()
        && value["nativeIO"]["joined"] == true
        && matches!(
            value["driver"]["status"].as_str(),
            Some("MEASURED" | "PREFLIGHT_PASSED")
        )
    {
        Ok(())
    } else {
        Err("shared Linux workload or native I/O owner failed".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn docker_reference_validates_the_owned_origin_control_carrier() {
        assert!(matches!(
            origin_control(&json!({}), Role::Reference),
            Ok(None)
        ));

        let docker = json!({"referenceControlCarrier": "docker-netns-fd"});
        let error = origin_control(&docker, Role::Reference).err().unwrap();
        assert_eq!(
            error.to_string(),
            "two owned origin management endpoints required"
        );
    }

    #[test]
    fn tcp_receipt_retention_does_not_limit_successful_connections() {
        let mut receipts = TcpReceipts::default();
        let local = "198.18.0.2:50000".parse().unwrap();
        let remote = "10.0.2.3:24000".parse().unwrap();
        for flow in 0..(2 * TCP_RECEIPT_LIMIT) {
            receipts.record(flow, local, remote);
        }
        assert_eq!(receipts.observed, (2 * TCP_RECEIPT_LIMIT) as u64);
        assert_eq!(receipts.rows.len(), TCP_RECEIPT_LIMIT);
        assert_eq!(receipts.rows[0]["actualLocalAddress"], "198.18.0.2:50000");
    }
}
