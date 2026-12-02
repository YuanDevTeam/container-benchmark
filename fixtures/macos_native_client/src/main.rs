//! Real Darwin kernel sockets for the shared full workload.
#![cfg(target_os = "macos")]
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
mod socket_scope;
#[path = "../../adapter/udp_io.rs"]
mod udp_io;

use full_client::{MacSocketPlan, mac_socket_plan};
use full_control::ClockBoundaryEndpoints;
use generator_policy_observation::{FreshOwnedThreadRole, Role, ThreadPolicy};
use serde_json::{Value, json};
use socket_scope::Interface;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{File, OpenOptions},
    future::Future,
    io::{self, Read, Write},
    mem::MaybeUninit,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    pin::Pin,
    sync::{Arc, Mutex},
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
    signal::unix::{SignalKind, signal},
};
use tokio_util::sync::CancellationToken;

trait AsyncReadWrite: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncReadWrite for T {}
type BoxIo = Box<dyn AsyncReadWrite>;
type Dialer =
    Arc<dyn Fn(usize) -> Pin<Box<dyn Future<Output = io::Result<BoxIo>> + Send>> + Send + Sync>;

const DNS: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)), 53);
const MAX_MANIFEST: u64 = 4 * 1024 * 1024;

struct Arguments {
    manifest: PathBuf,
    output: PathBuf,
    tunnel: String,
    physical: String,
    captures: BTreeSet<Ipv4Addr>,
    controls: BTreeSet<Ipv4Addr>,
    clock_boundaries: Option<ClockBoundaryEndpoints>,
    origin_controls: Option<ClockBoundaryEndpoints>,
}

fn addresses(values: &[String]) -> io::Result<BTreeSet<Ipv4Addr>> {
    let parsed = values
        .iter()
        .map(|value| {
            value
                .parse()
                .map_err(|_| io::Error::other("allowlist requires numeric IPv4"))
        })
        .collect::<io::Result<BTreeSet<_>>>()?;
    if parsed.len() != values.len() {
        return Err(io::Error::other("duplicate address in allowlist"));
    }
    Ok(parsed)
}

impl Arguments {
    fn parse(values: &[String]) -> io::Result<Self> {
        let separator = values.iter().position(|value| value == "--");
        if !matches!(values.len(), 10 | 13)
            || separator != Some(7)
            || (values.len() == 13
                && !matches!(
                    values[10].as_str(),
                    "--clock-boundaries" | "--origin-controls"
                ))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "usage: macos-native-client MANIFEST OUTPUT UTUN_IF PHYSICAL_IF ORIGIN_IP ORIGIN_IP 198.18.0.1 -- CONTROL_IP CONTROL_IP [--clock-boundaries|--origin-controls 127.0.0.1:HIT_PORT 127.0.0.1:MISS_PORT]",
            ));
        }
        let manifest = PathBuf::from(&values[0]);
        let output = PathBuf::from(&values[1]);
        if !manifest.is_absolute() || !output.is_absolute() {
            return Err(io::Error::other(
                "manifest and output paths must be absolute",
            ));
        }
        let (clock_boundaries, origin_controls) = if values.len() == 13 {
            let endpoint = |value: &str| {
                value.parse().map_err(|_| {
                    io::Error::other("forwarded control requires a numeric IPv4 endpoint")
                })
            };
            let endpoints = Some(ClockBoundaryEndpoints::new(
                endpoint(&values[11])?,
                endpoint(&values[12])?,
            )?);
            if values[10] == "--clock-boundaries" {
                (endpoints, None)
            } else {
                (None, endpoints)
            }
        } else {
            (None, None)
        };
        Ok(Self {
            manifest,
            output,
            tunnel: values[2].clone(),
            physical: values[3].clone(),
            captures: addresses(&values[4..7])?,
            controls: addresses(&values[8..10])?,
            clock_boundaries,
            origin_controls,
        })
    }

    fn validate_control_window(&self, manifest: &Value) -> io::Result<()> {
        if self.clock_boundaries.is_some()
            && (manifest["path"] != "macos-ne-utun" || manifest["preflightOnly"] != false)
        {
            return Err(io::Error::other(
                "clock boundaries require a formal macOS Network Extension window",
            ));
        }
        if self.origin_controls.is_some()
            && (manifest["path"] != "macos-ne-utun" || !manifest["preflightOnly"].is_boolean())
        {
            return Err(io::Error::other(
                "forwarded origin controls require a macOS Network Extension window",
            ));
        }
        Ok(())
    }

    fn validate_destinations(&self, plan: &MacSocketPlan) -> io::Result<()> {
        let capture = plan
            .origins
            .iter()
            .copied()
            .chain([Ipv4Addr::new(198, 18, 0, 1)])
            .collect::<BTreeSet<_>>();
        let controls: BTreeSet<_> = plan
            .controls
            .iter()
            .filter_map(|address| match address {
                SocketAddr::V4(address) => Some(*address.ip()),
                SocketAddr::V6(_) => None,
            })
            .collect();
        if capture != self.captures || controls != self.controls || controls.len() != 2 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "manifest destinations differ from preflight allowlists",
            ));
        }
        Ok(())
    }
}

fn origin_control_forwards(
    manifest: &Value,
    allowed: &BTreeSet<SocketAddr>,
    endpoints: ClockBoundaryEndpoints,
) -> io::Result<BTreeMap<SocketAddr, SocketAddr>> {
    let invalid = || io::Error::other("origin control forwards differ from the owned branches");
    let origins = manifest["origins"]
        .as_array()
        .filter(|origins| origins.len() == 2)
        .ok_or_else(invalid)?;
    let mut forwards = BTreeMap::new();
    for origin in origins {
        let destination = origin["controlAddress"]
            .as_str()
            .and_then(|value| value.parse::<SocketAddr>().ok())
            .filter(|address| allowed.contains(address))
            .ok_or_else(invalid)?;
        let endpoint = origin["cnBranch"]
            .as_str()
            .and_then(|branch| endpoints.for_branch(branch))
            .map(SocketAddr::V4)
            .ok_or_else(invalid)?;
        if forwards.values().any(|value| *value == endpoint)
            || forwards.insert(destination, endpoint).is_some()
        {
            return Err(invalid());
        }
    }
    Ok(forwards)
}

fn read_manifest(path: &Path) -> io::Result<Value> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)?;
    let meta = file.metadata()?;
    // SAFETY: geteuid has no arguments or preconditions.
    if !meta.is_file()
        || meta.len() == 0
        || meta.len() > MAX_MANIFEST
        || meta.mode() & 0o077 != 0
        || meta.uid() != unsafe { libc::geteuid() }
    {
        return Err(io::Error::other(
            "manifest must be a bounded private owned file",
        ));
    }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    file.take(MAX_MANIFEST + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_MANIFEST {
        return Err(io::Error::other("manifest length changed beyond bound"));
    }
    let value: Value = serde_json::from_slice(&bytes)?;
    let owner = path.parent().unwrap().canonicalize()?;
    let ca = PathBuf::from(value["caFile"].as_str().unwrap_or_default()).canonicalize()?;
    let barrier = PathBuf::from(value["measurementBarrierFile"].as_str().unwrap_or_default());
    if !ca.starts_with(&owner)
        || !ca.is_file()
        || barrier
            .parent()
            .and_then(|path| path.canonicalize().ok())
            .as_ref()
            != Some(&owner)
    {
        return Err(io::Error::other(
            "CA and barrier must be inside the owned fixture directory",
        ));
    }
    Ok(value)
}

#[derive(Default)]
struct Connections {
    tcp: BTreeMap<usize, Value>,
    control: BTreeMap<SocketAddr, Value>,
}

fn record_connection<K: Ord>(table: &mut BTreeMap<K, Value>, key: K, mut row: Value) {
    let completed = table
        .get(&key)
        .and_then(|previous| previous["connections"].as_u64())
        .unwrap_or(0)
        .saturating_add(1);
    row["connections"] = json!(completed);
    table.insert(key, row);
}

fn receipt_joined(receipt: &Value) -> bool {
    receipt["joined"] == true && receipt["allSocketOwnersReleased"] == true
}

fn cpu_usage() -> Option<(i64, i64)> {
    let mut usage = MaybeUninit::<libc::rusage>::uninit();
    // SAFETY: usage is writable for one rusage and is initialized on success.
    if unsafe { libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()) } != 0 {
        return None;
    }
    let usage = unsafe { usage.assume_init() };
    let micros = |value: libc::timeval| value.tv_sec * 1_000_000 + i64::from(value.tv_usec);
    Some((micros(usage.ru_utime), micros(usage.ru_stime)))
}

async fn run(
    manifest: &Value,
    plan: MacSocketPlan,
    tunnel: Arc<Interface>,
    physical: Arc<Interface>,
    stop: CancellationToken,
    clock_boundaries: Option<ClockBoundaryEndpoints>,
    origin_controls: Option<ClockBoundaryEndpoints>,
) -> io::Result<Value> {
    let source = plan.client;
    let targets = Arc::new(plan.tcp);
    let weak_h1_flows = plan.weak_h1_flows;
    let forwards = origin_controls
        .map(|endpoints| origin_control_forwards(manifest, &plan.controls, endpoints))
        .transpose()?
        .unwrap_or_default();
    let controls = plan.controls;
    let connections = Arc::new(Mutex::new(Connections::default()));
    let tcp_witnesses = connections.clone();
    let tcp_scope = tunnel.clone();
    let dialer: Dialer = Arc::new(move |flow| {
        let target = targets.get(flow).copied().flatten();
        let scope = tcp_scope.clone();
        let witnesses = tcp_witnesses.clone();
        let receive_buffer = weak_h1_flows.contains(&flow).then_some(8 * 1024);
        Box::pin(async move {
            let target = target.ok_or_else(|| io::Error::other("TCP flow outside schedule"))?;
            let (stream, calibration) = scope
                .connect_with_receive_buffer(Some(source), target, receive_buffer)
                .await?;
            let mut row = json!({"flow":flow,"actualLocalAddress":stream.local_addr()?.to_string(),
                "actualRemoteAddress":stream.peer_addr()?.to_string()});
            if let Some((buffer, window)) = calibration {
                row["weakReceiveBufferBytes"] = json!(buffer);
                row["weakTCPAdvertisedReceiveWindowBytes"] = json!(window);
            }
            record_connection(
                &mut witnesses
                    .lock()
                    .map_err(|_| io::Error::other("TCP evidence owner failed"))?
                    .tcp,
                flow,
                row,
            );
            Ok(Box::new(stream) as BoxIo)
        })
    });
    let control_witnesses = connections.clone();
    let control_scope = physical.clone();
    let control: full_control::ControlDialer = Arc::new(move |destination| {
        let owned = controls.contains(&destination);
        let forward = forwards.get(&destination).copied();
        let scope = control_scope.clone();
        let witnesses = control_witnesses.clone();
        Box::pin(async move {
            if !owned {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "control endpoint outside owned scope",
                ));
            }
            let stream = match forward {
                Some(endpoint) => TcpStream::connect(endpoint).await?,
                None => scope.connect(None, destination).await?,
            };
            let local = stream.local_addr()?;
            let remote = stream.peer_addr()?;
            let mut row = json!({"actualLocalAddress":local.to_string(),
                "actualRemoteAddress":remote.to_string()});
            if let Some(endpoint) = forward {
                if local.ip() != IpAddr::V4(Ipv4Addr::LOCALHOST) || remote != endpoint {
                    return Err(io::Error::other(
                        "TCP tuple differs from owned loopback forward",
                    ));
                }
                row["logicalRemoteAddress"] = json!(destination.to_string());
            }
            record_connection(
                &mut witnesses
                    .lock()
                    .map_err(|_| io::Error::other("control evidence owner failed"))?
                    .control,
                destination,
                row,
            );
            Ok(stream)
        })
    });
    let dns_policy = BTreeMap::from([(SocketAddr::from((source, 53000)), BTreeSet::from([DNS]))]);
    let (dns, dns_owner) =
        udp_io::Owner::bind_scoped(source, dns_policy, |local| tunnel.bind_udp(local)).await?;
    let (business, business_owner) = if plan.udp.is_empty() {
        (None, None)
    } else {
        match udp_io::Owner::bind_scoped(source, plan.udp, |local| tunnel.bind_udp(local)).await {
            Ok((io, owner)) => (Some(io), Some(owner)),
            Err(error) => {
                drop(dns);
                dns_owner.finish().await;
                return Err(error);
            }
        }
    };
    let result = full_client::run(
        manifest,
        dialer,
        stop,
        Some(dns),
        business,
        Some(control),
        clock_boundaries.or(origin_controls),
    )
    .await;
    let dns = dns_owner.finish().await;
    let business = match business_owner {
        Some(owner) => owner.finish().await,
        None => json!({"joined":true,"allSocketOwnersReleased":true,"notApplicable":true}),
    };
    let joined = receipt_joined(&dns) && receipt_joined(&business);
    let (client, error) = match result {
        Ok(value) => (value, None),
        Err(error) => (Value::Null, Some(error.to_string())),
    };
    let success = error.is_none()
        && joined
        && matches!(
            client["status"].as_str(),
            Some("MEASURED" | "PREFLIGHT_PASSED")
        );
    let witnesses = connections
        .lock()
        .map_err(|_| io::Error::other("native connection evidence failed"))?;
    Ok(json!({"schemaVersion":1,"packetPath":"macos-ne-utun",
        "runID":manifest["runID"],"windowID":manifest["windowID"],"fixtureClientIPv4":source.to_string(),
        "tunnelInterface":tunnel.name(),"physicalInterface":physical.name(),
        "tunnelInterfaceIndex":tunnel.index(),"physicalInterfaceIndex":physical.index(),
        "client":client,"error":error,"executionOK":success,
        "nativeIO":{"tcp":witnesses.tcp.values().collect::<Vec<_>>(),
            "control":witnesses.control.values().collect::<Vec<_>>(),
            "dns":dns,"businessUDP":business,"joined":joined}}))
}

fn write_result(file: &mut File, value: &Value) -> io::Result<()> {
    serde_json::to_writer(&mut *file, value)?;
    file.write_all(b"\n")?;
    file.sync_all()
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Arguments::parse(&std::env::args().skip(1).collect::<Vec<_>>())?;
    let manifest = read_manifest(&args.manifest)?;
    args.validate_control_window(&manifest)?;
    let plan = mac_socket_plan(&manifest)?;
    let dns_runtime = compound_dns::DnsRuntime::from_manifest(&manifest)?;
    args.validate_destinations(&plan)?;
    let tunnel = Arc::new(Interface::open(&args.tunnel, Some(plan.client))?);
    let physical = Arc::new(Interface::open(&args.physical, None)?);
    generator_policy_observation::record(Role::ParentStart);
    let cpu_start = cpu_usage();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .on_thread_start(|| {
            generator_policy_observation::owned_thread_start(
                FreshOwnedThreadRole::TokioStartIncludingBlocking,
                ThreadPolicy::Inherit,
            );
        })
        .enable_all()
        .build()?;
    let mut value = runtime.block_on(async {
        let mut interrupt = signal(SignalKind::interrupt())?;
        let mut terminate = signal(SignalKind::terminate())?;
        let stop = CancellationToken::new();
        let waiter = stop.clone();
        let watcher = tokio::spawn(async move {
            tokio::select! {
                _ = waiter.cancelled() => (),
                _ = interrupt.recv() => waiter.cancel(),
                _ = terminate.recv() => waiter.cancel(),
            }
        });
        let result = run(
            &manifest,
            plan,
            tunnel,
            physical,
            stop.clone(),
            args.clock_boundaries,
            args.origin_controls,
        )
        .await;
        stop.cancel();
        let signal_joined = watcher.await.is_ok();
        let mut value = result.unwrap_or_else(|error| {
            json!({
                "schemaVersion":1,"packetPath":"macos-ne-utun",
                "runID":manifest["runID"],"windowID":manifest["windowID"],
                "client":null,"error":error.to_string(),"executionOK":false
            })
        });
        value["nativeIO"]["signalTaskJoined"] = json!(signal_joined);
        if !signal_joined {
            value["executionOK"] = json!(false);
        }
        Ok::<_, io::Error>(value)
    })?;
    value["generatorPolicy"] = generator_policy_observation::snapshot(ThreadPolicy::Inherit);
    value["generatorDNSRuntime"] = json!(dns_runtime.name());
    drop(runtime);
    if let Some(((user_before, system_before), (user_after, system_after))) =
        cpu_start.zip(cpu_usage())
    {
        value["parentSelfResources"] = json!({
            "userCPUMicros": user_after - user_before,
            "systemCPUMicros": system_after - system_before,
        });
    }
    let mut output = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&args.output)?;
    write_result(&mut output, &value)?;
    if value["executionOK"] == true {
        Ok(())
    } else {
        Err("native Mac workload or owned I/O failed".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_arguments() -> [String; 10] {
        [
            "/owned/manifest.json",
            "/owned/client.json",
            "utun9",
            "en7",
            "192.168.10.30",
            "192.168.10.31",
            "198.18.0.1",
            "--",
            "192.168.10.31",
            "192.168.10.30",
        ]
        .map(str::to_owned)
    }

    #[test]
    fn capture_and_control_match_actual_manifest_destinations() {
        let mut arguments = base_arguments();
        let plan = MacSocketPlan {
            client: "198.18.0.2".parse().unwrap(),
            origins: ["192.168.10.30", "192.168.10.31"]
                .map(|ip| ip.parse().unwrap())
                .into(),
            controls: ["192.168.10.30:28200", "192.168.10.31:28200"]
                .map(|ep| ep.parse().unwrap())
                .into(),
            tcp: Vec::new(),
            udp: BTreeMap::new(),
        };
        assert!(
            Arguments::parse(&arguments)
                .unwrap()
                .validate_destinations(&plan)
                .is_ok()
        );
        arguments[4] = "192.0.2.1".into();
        assert!(
            Arguments::parse(&arguments)
                .unwrap()
                .validate_destinations(&plan)
                .is_err()
        );
        arguments[4] = arguments[5].clone();
        assert!(Arguments::parse(&arguments).is_err());
    }

    #[test]
    fn clock_boundary_routes_are_owned_ordered_loopback_endpoints() {
        let mut arguments = base_arguments().to_vec();
        assert!(
            Arguments::parse(&arguments)
                .unwrap()
                .clock_boundaries
                .is_none()
        );
        arguments.extend(
            ["--clock-boundaries", "127.0.0.1:28001", "127.0.0.1:28002"].map(str::to_owned),
        );
        let args = Arguments::parse(&arguments).unwrap();
        let endpoints = args.clock_boundaries.unwrap();
        assert_eq!(
            endpoints.for_branch("hit"),
            Some("127.0.0.1:28001".parse().unwrap())
        );
        assert_eq!(
            endpoints.for_branch("miss"),
            Some("127.0.0.1:28002".parse().unwrap())
        );
        assert!(
            args.validate_control_window(&json!({"path":"macos-ne-utun","preflightOnly":false}))
                .is_ok()
        );
        assert!(
            args.validate_control_window(&json!({"path":"macos-ne-utun","preflightOnly":true}))
                .is_err()
        );
        assert!(
            args.validate_control_window(&json!({"path":"linux-real-tun","preflightOnly":false}))
                .is_err()
        );
        for endpoint in [
            "127.0.0.1:0",
            "127.0.0.1:28002",
            "127.0.0.2:28003",
            "[::1]:28001",
            "localhost:28001",
        ] {
            arguments[11] = endpoint.into();
            assert!(Arguments::parse(&arguments).is_err(), "accepted {endpoint}");
        }
    }

    #[test]
    fn origin_controls_follow_the_frozen_branch_endpoints() {
        let mut arguments = base_arguments().to_vec();
        arguments
            .extend(["--origin-controls", "127.0.0.1:28001", "127.0.0.1:28002"].map(str::to_owned));
        let args = Arguments::parse(&arguments).unwrap();
        assert!(args.clock_boundaries.is_none());
        let endpoints = args.origin_controls.unwrap();
        for preflight in [true, false] {
            assert!(
                args.validate_control_window(
                    &json!({"path":"macos-ne-utun","preflightOnly":preflight})
                )
                .is_ok()
            );
        }
        assert!(
            args.validate_control_window(&json!({"path":"linux-real-tun","preflightOnly":true}))
                .is_err()
        );

        let hit: SocketAddr = "192.168.10.31:28200".parse().unwrap();
        let miss: SocketAddr = "192.168.10.30:28200".parse().unwrap();
        let allowed = BTreeSet::from([hit, miss]);
        let mut manifest = json!({"origins":[
            {"cnBranch":"miss","controlAddress":miss.to_string()},
            {"cnBranch":"hit","controlAddress":hit.to_string()}
        ]});
        assert_eq!(
            origin_control_forwards(&manifest, &allowed, endpoints).unwrap(),
            BTreeMap::from([
                (hit, "127.0.0.1:28001".parse().unwrap()),
                (miss, "127.0.0.1:28002".parse().unwrap()),
            ])
        );
        manifest["origins"][0]["controlAddress"] = json!("192.168.10.29:28200");
        assert!(origin_control_forwards(&manifest, &allowed, endpoints).is_err());
        manifest["origins"][0]["controlAddress"] = json!(miss.to_string());
        manifest["origins"][0]["cnBranch"] = json!("hit");
        assert!(origin_control_forwards(&manifest, &allowed, endpoints).is_err());

        for endpoint in ["127.0.0.1:0", "127.0.0.1:28002", "192.168.10.31:28001"] {
            arguments[11] = endpoint.into();
            assert!(Arguments::parse(&arguments).is_err(), "accepted {endpoint}");
        }
    }
}
