//! Scoped native kernel sockets for the shared full workload.
use crate::compound_dns;
use crate::full_client::{NativeSocketPlan, native_socket_plan};
use crate::full_control::{self, ClockBoundaryEndpoints};
use crate::generator_policy_observation::{Role, ThreadPolicy};
#[cfg(windows)]
use crate::socket_scope;
use crate::socket_scope::Interface;
use crate::{BoxIo, Dialer, full_client, generator_policy_observation, udp_io};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex},
};
#[cfg(not(target_os = "android"))]
use std::{
    fs::{File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
};
use tokio::net::TcpStream;
use tokio_util::sync::CancellationToken;

const DNS: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)), 53);
#[cfg(not(target_os = "android"))]
const MAX_MANIFEST: u64 = 4 * 1024 * 1024;
#[cfg(target_os = "android")]
const PACKET_PATH: &str = "android-vpnservice-real-tun";
#[cfg(target_os = "macos")]
const PACKET_PATH: &str = "macos-ne-utun";
#[cfg(windows)]
const PACKET_PATH: &str = "windows-uwp";

#[cfg(not(target_os = "android"))]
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

#[cfg(not(target_os = "android"))]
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

#[cfg(not(target_os = "android"))]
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
                "usage: native-client MANIFEST OUTPUT TUNNEL_IF PHYSICAL_IF ORIGIN_IP ORIGIN_IP 198.18.0.1 -- CONTROL_IP CONTROL_IP [--clock-boundaries|--origin-controls 127.0.0.1:HIT_PORT 127.0.0.1:MISS_PORT]",
            ));
        }
        let manifest = PathBuf::from(&values[0]);
        let output = PathBuf::from(&values[1]);
        if !manifest.is_absolute() || !output.is_absolute() {
            return Err(io::Error::other(
                "manifest and output paths must be absolute",
            ));
        }
        if values[2] == values[3] {
            return Err(io::Error::other(
                "tunnel and physical interfaces must be distinct",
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
            && (manifest["path"] != PACKET_PATH || manifest["preflightOnly"] != false)
        {
            return Err(io::Error::other(
                "clock boundaries require a formal native tunnel window",
            ));
        }
        if self.origin_controls.is_some()
            && (manifest["path"] != PACKET_PATH || !manifest["preflightOnly"].is_boolean())
        {
            return Err(io::Error::other(
                "forwarded origin controls require a native tunnel window",
            ));
        }
        Ok(())
    }

    fn validate_destinations(&self, plan: &NativeSocketPlan) -> io::Result<()> {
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

#[cfg(not(target_os = "android"))]
fn read_manifest(path: &Path) -> io::Result<Value> {
    let file = open_manifest(path)?;
    let meta = file.metadata()?;
    if !meta.is_file()
        || meta.len() == 0
        || meta.len() > MAX_MANIFEST
        || !manifest_metadata_qualified(&meta)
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

#[cfg(target_os = "macos")]
fn open_manifest(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
}

#[cfg(windows)]
fn open_manifest(path: &Path) -> io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
    OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
}

#[cfg(target_os = "macos")]
fn manifest_metadata_qualified(meta: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    // SAFETY: geteuid has no arguments or preconditions.
    meta.mode() & 0o077 == 0 && meta.uid() == unsafe { libc::geteuid() }
}

#[cfg(windows)]
fn manifest_metadata_qualified(meta: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
    // The harness owns this directory and its ACL; never follow a final reparse point.
    meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0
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

#[cfg(target_os = "macos")]
fn cpu_usage() -> Option<(i64, i64)> {
    let mut usage = std::mem::MaybeUninit::<libc::rusage>::uninit();
    // SAFETY: usage is writable for one rusage and is initialized on success.
    if unsafe { libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()) } != 0 {
        return None;
    }
    let usage = unsafe { usage.assume_init() };
    let micros = |value: libc::timeval| value.tv_sec * 1_000_000 + i64::from(value.tv_usec);
    Some((micros(usage.ru_utime), micros(usage.ru_stime)))
}

#[cfg(windows)]
fn cpu_usage() -> Option<(i64, i64)> {
    use windows_sys::Win32::{
        Foundation::FILETIME,
        System::Threading::{GetCurrentProcess, GetProcessTimes},
    };
    let (mut created, mut exited, mut kernel, mut user) = (
        FILETIME::default(),
        FILETIME::default(),
        FILETIME::default(),
        FILETIME::default(),
    );
    // SAFETY: the pseudo handle is valid and each FILETIME slot is distinct and writable.
    if unsafe {
        GetProcessTimes(
            GetCurrentProcess(),
            &mut created,
            &mut exited,
            &mut kernel,
            &mut user,
        )
    } == 0
    {
        return None;
    }
    let micros = |time: FILETIME| {
        i64::try_from((u64::from(time.dwHighDateTime) << 32 | u64::from(time.dwLowDateTime)) / 10)
            .ok()
    };
    Some((micros(user)?, micros(kernel)?))
}

#[cfg(target_os = "macos")]
fn watch_signals(stop: CancellationToken) -> io::Result<tokio::task::JoinHandle<()>> {
    use tokio::signal::unix::{SignalKind, signal};
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;
    Ok(tokio::spawn(async move {
        tokio::select! {
            _ = stop.cancelled() => (),
            _ = interrupt.recv() => stop.cancel(),
            _ = terminate.recv() => stop.cancel(),
        }
    }))
}

#[cfg(windows)]
fn watch_signals(stop: CancellationToken) -> io::Result<tokio::task::JoinHandle<()>> {
    let mut interrupt = tokio::signal::windows::ctrl_c()?;
    let mut terminate = tokio::signal::windows::ctrl_break()?;
    Ok(tokio::spawn(async move {
        tokio::select! {
            _ = stop.cancelled() => (),
            _ = interrupt.recv() => stop.cancel(),
            _ = terminate.recv() => stop.cancel(),
        }
    }))
}

async fn run(
    manifest: &Value,
    plan: NativeSocketPlan,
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
    let receipt = json!({"schemaVersion":1,"packetPath":PACKET_PATH,
        "runID":manifest["runID"],"windowID":manifest["windowID"],"fixtureClientIPv4":source.to_string(),
        "client":client,"error":error,"executionOK":success,
        "nativeIO":{"tcp":witnesses.tcp.values().collect::<Vec<_>>(),
            "control":witnesses.control.values().collect::<Vec<_>>(),
            "dns":dns,"businessUDP":business,"joined":joined}});
    #[cfg(not(target_os = "android"))]
    let receipt = {
        let mut value = receipt;
        value["tunnelInterface"] = json!(tunnel.name());
        value["physicalInterface"] = json!(physical.name());
        value["tunnelInterfaceIndex"] = json!(tunnel.index());
        value["physicalInterfaceIndex"] = json!(physical.index());
        value
    };
    Ok(receipt)
}

#[cfg(not(target_os = "android"))]
fn write_result(file: &mut File, value: &Value) -> io::Result<()> {
    serde_json::to_writer(&mut *file, value)?;
    file.write_all(b"\n")?;
    file.sync_all()
}

#[cfg(windows)]
fn masque_node_dns_witness(values: &[String]) -> io::Result<()> {
    use full_client::dns::{answer, question};
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let [manifest, interface] = values else {
        return Err(io::Error::other(
            "expected a frozen manifest and VPN ifIndex",
        ));
    };
    let manifest = read_manifest(Path::new(manifest))?;
    let names = ["hit.masque-witness.invalid", "miss.masque-witness.invalid"];
    if manifest["path"] != PACKET_PATH
        || manifest["masqueNodeDnsWitness"] != json!(names)
        || !matches!(
            manifest["profileID"].as_str(),
            Some("masque-h3-l4proxy-dns" | "masque-h3-ip-dns" | "masque-h2-ip-dns")
        )
    {
        return Err(io::Error::other(
            "manifest does not authorize the MASQUE DNS witness",
        ));
    }
    let source = Ipv4Addr::new(198, 18, 0, 2);
    let tunnel = Interface::open(interface, Some(source))?;
    let mut rows = Vec::new();
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            tokio::time::timeout(Duration::from_secs(12), async {
                let udp = tunnel.bind_udp(SocketAddr::from((source, 53001)))?;
                udp.connect(DNS).await?;
                let mut reply = [0; 512];
                for (index, name) in names.iter().enumerate() {
                    let alias = Ipv4Addr::new(198, 19, 254, 4 + index as u8);
                    let id = 62400 + index as u16;
                    let query = question(id, name)?;
                    if udp.send(&query).await? != query.len() {
                        return Err(io::Error::other("incomplete MASQUE alias DNS request"));
                    }
                    let length = udp.recv(&mut reply).await?;
                    answer(&reply[..length], id, alias)?;
                    let mut tcp = tunnel.connect(Some(source), SocketAddr::from((alias, 28201))).await?;
                    // The origin rejects this path before entering the pressure ledger.
                    let get = format!(
                        "GET /_vole_masque_node_dns HTTP/1.1\r\nHost: {name}\r\nConnection: close\r\n\r\n"
                    );
                    tcp.write_all(get.as_bytes()).await?;
                    let mut response = String::new();
                    tcp.take(2048).read_to_string(&mut response).await?;
                    let (headers, body) = response
                        .split_once("\r\n\r\n")
                        .ok_or_else(|| io::Error::other("incomplete MASQUE witness origin reply"))?;
                    let origin_reply: Value = serde_json::from_str(body.trim())?;
                    if !headers.starts_with("HTTP/1.1 400 ")
                        || origin_reply != json!({"schema_version": 1, "error": "invalid data path"})
                    {
                        return Err(io::Error::other("MASQUE witness did not reach its owned origin"));
                    }
                    rows.push(json!({"name": name, "alias": alias.to_string(), "originReplyVerified": true}));
                }
                Ok::<(), io::Error>(())
            })
            .await
            .map_err(|_| io::Error::other("MASQUE node DNS witness timed out"))?
        })?;
    println!(
        "{}",
        json!({
            "kind": "windows-native-masque-node-dns-v1",
            "runID": manifest["runID"],
            "windowID": manifest["windowID"],
            "tunnelInterface": tunnel.index(),
        "sourceIPv4": source.to_string(),
            "rows": rows,
        })
    );
    Ok(())
}

/// Called on an app-owned worker thread. No host routes or process signals are changed.
#[cfg(target_os = "android")]
pub fn run_android(
    manifest: Value,
    vpn_network: u64,
    physical_network: u64,
    cancel: CancellationToken,
) -> io::Result<Value> {
    if vpn_network == physical_network || manifest["path"] != PACKET_PATH {
        return Err(io::Error::other(
            "Android requires distinct VPN and control networks",
        ));
    }
    let plan = native_socket_plan(&manifest)?;
    let tunnel = Arc::new(Interface::new(vpn_network, Some(plan.client))?);
    let physical = Arc::new(Interface::new(physical_network, None)?);
    let dns_runtime = compound_dns::DnsRuntime::from_manifest(&manifest)?;
    generator_policy_observation::record(Role::ParentStart);
    let mut value =
        crate::runtime()?.block_on(run(&manifest, plan, tunnel, physical, cancel, None, None))?;
    value["tunnelNetworkHandle"] = json!(vpn_network);
    value["physicalNetworkHandle"] = json!(physical_network);
    value["generatorPolicy"] = generator_policy_observation::snapshot(ThreadPolicy::Inherit);
    value["generatorDNSRuntime"] = json!(dns_runtime.name());
    Ok(value)
}

#[cfg(not(target_os = "android"))]
pub fn run_cli() -> Result<(), Box<dyn std::error::Error>> {
    let supplied = std::env::args().skip(1).collect::<Vec<_>>();
    #[cfg(windows)]
    if supplied
        .first()
        .is_some_and(|arg| arg == "--masque-node-dns-witness")
    {
        return Ok(masque_node_dns_witness(&supplied[1..])?);
    }
    let args = Arguments::parse(&supplied)?;
    let manifest = read_manifest(&args.manifest)?;
    #[cfg(windows)]
    if manifest["outputFile"].as_str().map(Path::new) != Some(args.output.as_path()) {
        return Err(io::Error::other("manifest output differs from the owned result path").into());
    }
    args.validate_control_window(&manifest)?;
    let plan = native_socket_plan(&manifest)?;
    let dns_runtime = compound_dns::DnsRuntime::from_manifest(&manifest)?;
    args.validate_destinations(&plan)?;
    let tunnel = Arc::new(Interface::open(&args.tunnel, Some(plan.client))?);
    let physical = Arc::new(Interface::open(&args.physical, None)?);
    if tunnel.index() == physical.index() {
        return Err(
            io::Error::other("tunnel and physical sockets selected the same interface").into(),
        );
    }
    #[cfg(windows)]
    let finite_timer = (manifest["preflightOnly"] == true)
        .then(socket_scope::FiniteTimerPeriod::request)
        .transpose()?;
    generator_policy_observation::record(Role::ParentStart);
    let cpu_start = cpu_usage();
    let runtime = crate::runtime()?;
    let mut value = runtime.block_on(async {
        let stop = CancellationToken::new();
        let watcher = watch_signals(stop.clone())?;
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
                "schemaVersion":1,"packetPath":PACKET_PATH,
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
    #[cfg(windows)]
    if let Some(period) = finite_timer {
        drop(period);
        value["finiteTimerPeriodMS"] = json!(1);
    }
    if let Some(((user_before, system_before), (user_after, system_after))) =
        cpu_start.zip(cpu_usage())
    {
        value["parentSelfResources"] = json!({
            "userCPUMicros": user_after - user_before,
            "systemCPUMicros": system_after - system_before,
        });
    }
    let mut options = OpenOptions::new();
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut output = options.create_new(true).write(true).open(&args.output)?;
    write_result(&mut output, &value)?;
    if value["executionOK"] == true {
        Ok(())
    } else {
        Err("native workload or owned I/O failed".into())
    }
}

#[cfg(all(test, not(target_os = "android")))]
mod tests {
    use super::*;

    fn base_arguments() -> [String; 10] {
        let mut args = [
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
        .map(str::to_owned);
        if cfg!(windows) {
            args[0] = r"C:\owned\manifest.json".into();
            args[1] = r"C:\owned\client.json".into();
            args[2] = "8".into();
            args[3] = "12".into();
        }
        args
    }

    #[test]
    fn capture_and_control_match_actual_manifest_destinations() {
        let mut arguments = base_arguments();
        let plan = NativeSocketPlan {
            client: "198.18.0.2".parse().unwrap(),
            origins: ["192.168.10.30", "192.168.10.31"]
                .map(|ip| ip.parse().unwrap())
                .into(),
            controls: ["192.168.10.30:28200", "192.168.10.31:28200"]
                .map(|ep| ep.parse().unwrap())
                .into(),
            tcp: Vec::new(),
            weak_h1_flows: BTreeSet::new(),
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
            args.validate_control_window(&json!({"path":PACKET_PATH,"preflightOnly":false}))
                .is_ok()
        );
        assert!(
            args.validate_control_window(&json!({"path":PACKET_PATH,"preflightOnly":true}))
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
                    &json!({"path":PACKET_PATH,"preflightOnly":preflight})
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
