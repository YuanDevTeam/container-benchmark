//! Versioned full HTTP/HTTPS/UDP workload over an explicitly owned packet dialer.
//! Every byte numerator comes from a receiving owner; prepared/diagnostic work
//! and protocol ACKs are separate. Native evidence remains available on failure.
#[path = "full_client/dns.rs"]
pub(crate) mod dns;
#[path = "full_client/http.rs"]
mod http;
#[path = "full_client/report.rs"]
mod report;

use self::http::{Connection, FlowConnection, SlowRead};
use crate::{
    Dialer,
    critical_timer::Backend,
    full_control::{ClockBoundaryEndpoints, Control, ControlDialer},
    full_pacer::{Admission, FlowSpec, Pacer, Slot},
    full_udp,
    generator_policy_observation::ThreadPolicy,
    udp_io::UdpIo,
};
use bytes::Bytes;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    net::Ipv4Addr,
    sync::{Arc, atomic::Ordering},
    time::Duration,
};
use tokio::{
    sync::mpsc,
    task::JoinSet,
    time::{Instant, sleep_until},
};
use tokio_util::sync::CancellationToken;

const BODY_BYTES: usize = 65536;
const FINITE_LATENCY_WARNING: Duration = Duration::from_millis(750);
const FINITE_CELL_TIMEOUT: Duration = Duration::from_secs(2);
const FINITE_HTTP_CELLS: u32 = 12;
pub(crate) const RAW_REFERENCE_POLICY: &str = "mihomo-raw-delivery-v1";
pub(crate) const WORKLOAD_VERSION: &str = "mac-compound-http-https-udp-1000-mitm-js-ne-v1";
pub(crate) const WEAK_WORKLOAD_VERSION: &str = "apple-ne-weak-mitm-js-v1";
const WEAK_ACTIVE_SECONDS: u64 = 110;
const MAC_TUN_PATH: &str = "macos-ne-utun";
const LINUX_TUN_PATH: &str = "linux-real-tun";
const OPENWRT_TUN_PATH: &str = "openwrt-25-lan-tun";
const ANDROID_TUN_PATH: &str = "android-vpnservice-real-tun";
const WINDOWS_TUN_PATH: &str = "windows-uwp";

#[cfg(target_os = "linux")]
pub(crate) fn linux_vole_manifest(value: &Value) -> bool {
    cfg!(feature = "linux-vole")
        && value["executionDriver"] == "linux-vole"
        && matches!(value["mode"].as_str(), Some("js" | "mixed"))
        && matches!(
            value["path"].as_str(),
            Some(LINUX_TUN_PATH | OPENWRT_TUN_PATH)
        )
        && value["fixtureClientIPv4"] == "198.18.0.2"
        && value["generatorThreadPolicy"] == "inherit"
        && value["generatorTimerBackend"] == "ordinary"
        && value["generatorTimerScheduling"] == "qos"
        && [
            "referenceClient",
            "referenceForProcessingMode",
            "referenceMeasurementPolicy",
        ]
        .iter()
        .all(|key| value.get(*key).is_none())
}

#[cfg(not(target_os = "linux"))]
fn linux_vole_manifest(_: &Value) -> bool {
    false
}

fn error(message: impl Into<String>) -> io::Error {
    io::Error::other(message.into())
}

pub(super) fn fixture_client_ipv4(manifest: &Value) -> io::Result<Ipv4Addr> {
    let address: Ipv4Addr = text(manifest, "fixtureClientIPv4")?
        .parse()
        .map_err(|_| error("fixture client IPv4 invalid"))?;
    let [first, second, _, _] = address.octets();
    let allowed = match manifest["path"].as_str() {
        Some(MAC_TUN_PATH) => first == 198 && matches!(second, 18 | 19),
        Some(LINUX_TUN_PATH | OPENWRT_TUN_PATH | ANDROID_TUN_PATH | WINDOWS_TUN_PATH) => {
            address == Ipv4Addr::new(198, 18, 0, 2)
        }
        _ => false,
    };
    if !allowed {
        return Err(error("fixture client IPv4 is outside the owned TUN range"));
    }
    Ok(address)
}
fn text(value: &Value, key: &str) -> io::Result<String> {
    value[key]
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| error(format!("full manifest requires {key}")))
}
fn number(value: &Value, key: &str) -> io::Result<u64> {
    value[key]
        .as_u64()
        .ok_or_else(|| error(format!("full manifest requires unsigned {key}")))
}
fn hash(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}
fn digest_text(digest: impl AsRef<[u8]>) -> String {
    digest
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}
fn hex_id(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

#[derive(Clone)]
struct Target {
    host: String,
    port: u16,
    family: String,
    branch: String,
    ipv4: Ipv4Addr,
    origin_leaf_sha256: String,
    expected_source_sha256: String,
}
#[derive(Clone)]
struct Flow {
    flow: usize,
    family: String,
    branch: String,
    direction: String,
    target: Option<usize>,
    destinations: u16,
}
struct Origin {
    udp_base: u16,
    branch: String,
    ipv4: Ipv4Addr,
    expected_source_ipv4: Ipv4Addr,
    control_address: std::net::SocketAddr,
    control_token: String,
}
struct Config {
    window: String,
    token: String,
    mode: String,
    ca_file: String,
    mitm_ca_sha256: String,
    original_body: Bytes,
    original_sha256: String,
    native_sha256: String,
    final_sha256: String,
    targets: Vec<Target>,
    flows: Vec<Flow>,
    origins: Vec<Origin>,
    udp: bool,
    udp_source_base: u16,
    preflight: bool,
    reference: bool,
    raw_reference: bool,
    native_hop_ack_witness: bool,
    weak: bool,
    backend: Backend,
    policy: ThreadPolicy,
    client_ipv4: Ipv4Addr,
}

impl Config {
    fn parse(value: &Value) -> io::Result<Self> {
        let mode = text(value, "mode")?;
        let reference = mode == "off"
            && cfg!(feature = "linux-reference")
            && value.get("executionDriver").is_none()
            && value["referenceClient"] == "mihomo"
            && matches!(
                value["referenceForProcessingMode"].as_str(),
                Some("js" | "mixed")
            );
        let raw_reference = match value.get("referenceMeasurementPolicy") {
            None => false,
            Some(Value::String(policy))
                if policy == RAW_REFERENCE_POLICY
                    && reference
                    && value["path"] == LINUX_TUN_PATH =>
            {
                true
            }
            _ => {
                return Err(error(
                    "raw measurement policy requires the Linux Mihomo reference",
                ));
            }
        };
        let window = text(value, "windowID")?;
        let token = text(value, "token")?;
        let preflight = value["preflightOnly"].as_bool().unwrap_or(false);
        let weak = value["workloadVersion"] == WEAK_WORKLOAD_VERSION;
        if weak {
            if !cfg!(target_os = "macos")
                || value["path"] != MAC_TUN_PATH
                || value.get("executionDriver").is_some()
                || value.get("referenceClient").is_some()
                || value.get("referenceForProcessingMode").is_some()
                || value["compound"]["dnsQPS"] != 100
                || value["flows"] != 64
                || value["weakNetwork"]
                    != json!({"cleanSeconds":20,"weakSeconds":60,"recoverySeconds":30,
                        "holdMilliseconds":2000,"readBytesPerSecond":32768,"repeatSeconds":10})
            {
                return Err(error("weak network requires the frozen macOS NE scenario"));
            }
        } else if value["workloadVersion"] != WORKLOAD_VERSION || value.get("weakNetwork").is_some()
        {
            return Err(error("unknown compound workload version or variant"));
        }
        let native_hop_ack_witness = match value.get("nativeHopAckWitness") {
            None => false,
            Some(Value::Bool(true))
                if !preflight
                    && !reference
                    && matches!(
                        value["profileID"].as_str(),
                        Some("hysteria2-native-hop" | "hysteria2-native-hop-salamander")
                    ) =>
            {
                true
            }
            _ => {
                return Err(error(
                    "native-hop ACK witness requires a formal native HY2 hop window",
                ));
            }
        };
        let client_ipv4 = fixture_client_ipv4(value)?;
        let path_valid = if reference {
            value["path"] == LINUX_TUN_PATH
        } else if linux_vole_manifest(value) {
            true
        } else {
            let native_path = if cfg!(windows) {
                WINDOWS_TUN_PATH
            } else if cfg!(target_os = "android") {
                ANDROID_TUN_PATH
            } else {
                MAC_TUN_PATH
            };
            value.get("executionDriver").is_none() && value["path"] == native_path
        };
        if (!matches!(mode.as_str(), "js" | "mixed") && !reference)
            || value["generatorTimerScheduling"] != "qos"
            || !path_valid
            || !hex_id(&token, 64)
            || window.is_empty()
            || window.len() > 96
            || !window
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
            || number(value, "offeredMbps")? != if weak { 100 } else { 1000 }
            || number(value, "bodyBytes")? != BODY_BYTES as u64
            || number(value, "seconds")? != if weak { WEAK_ACTIVE_SECONDS } else { 60 }
            || number(value, "drainSeconds")? != 10
            || (preflight && value["diagnostic"] != true)
        {
            return Err(error(
                "compound workload identity or exact frozen dimensions are invalid",
            ));
        }
        let mut targets = Vec::new();
        for row in value["targets"]
            .as_array()
            .filter(|rows| rows.len() == 6)
            .ok_or_else(|| error("full workload requires six family/branch targets"))?
        {
            let host = text(row, "host")?;
            let port =
                u16::try_from(number(row, "port")?).map_err(|_| error("target port overflow"))?;
            let family = text(row, "family")?;
            let branch = text(row, "cnBranch")?;
            let ipv4 = text(row, "ipv4")?
                .parse::<Ipv4Addr>()
                .map_err(|_| error("target IPv4 invalid"))?;
            if host.is_empty()
                || host.len() > 253
                || !host
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b".-".contains(&byte))
                || port < 1024
                || !ipv4.is_private()
                || !matches!(family.as_str(), "http-plain" | "https-h1" | "https-h2")
                || !matches!(branch.as_str(), "hit" | "miss")
            {
                return Err(error("invalid owned full workload target"));
            }
            let origin_leaf_sha256 = text(row, "originLeafSHA256")?;
            let expected_source_sha256 = text(row, "expectedSourceSHA256")?;
            if !hex_id(&origin_leaf_sha256, 64) || !hex_id(&expected_source_sha256, 64) {
                return Err(error("frozen leaf/source hashes required"));
            }
            targets.push(Target {
                host,
                port,
                family,
                branch,
                ipv4,
                origin_leaf_sha256,
                expected_source_sha256,
            });
        }
        let mut origins = Vec::new();
        let branch_ports = value.get("originPortsByBranch").is_some();
        for row in value["origins"]
            .as_array()
            .filter(|rows| rows.len() == 2)
            .ok_or_else(|| error("two independent branch origins required"))?
        {
            let udp_base = u16::try_from(number(
                if branch_ports { row } else { value },
                "udpBasePort",
            )?)
            .map_err(|_| error("UDP base port invalid"))?;
            if !(1024..=u16::MAX - 63).contains(&udp_base) {
                return Err(error("UDP destination range invalid"));
            }
            origins.push(Origin {
                udp_base,
                branch: text(row, "cnBranch")?,
                ipv4: text(row, "ipv4")?
                    .parse()
                    .map_err(|_| error("origin IPv4 invalid"))?,
                expected_source_ipv4: text(row, "expectedSourceIPv4")?
                    .parse()
                    .map_err(|_| error("expected origin source IPv4 invalid"))?,
                control_address: text(row, "controlAddress")?
                    .parse()
                    .map_err(|_| error("origin control address invalid"))?,
                control_token: text(row, "controlToken")?,
            });
        }
        if origins[0].ipv4 == origins[1].ipv4
            && (!branch_ports
                || origins[0].control_address == origins[1].control_address
                || origins[0].udp_base.abs_diff(origins[1].udp_base) < 64
                || targets
                    .iter()
                    .map(|row| row.port)
                    .collect::<BTreeSet<_>>()
                    .len()
                    != targets.len())
        {
            return Err(error("shared origin IP requires independent branch ports"));
        }
        if origins
            .iter()
            .map(|row| row.branch.as_str())
            .collect::<BTreeSet<_>>()
            != BTreeSet::from(["hit", "miss"])
            || origins.iter().any(|row| {
                !row.ipv4.is_private()
                    || row.control_address.ip() != std::net::IpAddr::V4(row.ipv4)
                    || row.control_address.port() < 1024
            })
        {
            return Err(error(
                "UDP CN branches require two distinct owned numeric origins",
            ));
        }
        for target in &targets {
            if !origins
                .iter()
                .any(|row| row.branch == target.branch && row.ipv4 == target.ipv4)
            {
                return Err(error("target branch does not match frozen origin"));
            }
        }
        let mut flows = Vec::new();
        for (index, row) in value["fullFlows"]
            .as_array()
            .filter(|rows| rows.len() == 64)
            .ok_or_else(|| error("ordered 64 full flows required"))?
            .iter()
            .enumerate()
        {
            let family = text(row, "family")?;
            let branch = text(row, "cnBranch")?;
            let direction = text(row, "direction")?;
            let destinations = u16::try_from(number(row, "associationDestinations")?)
                .map_err(|_| error("UDP destination count invalid"))?;
            let target = if family == "udp" {
                None
            } else {
                Some(number(row, "targetIndex")? as usize)
            };
            if number(row, "flow")? != index as u64
                || !matches!(direction.as_str(), "up" | "down")
                || !matches!(branch.as_str(), "hit" | "miss")
                || !matches!(destinations, 1 | 64)
                || !matches!(
                    family.as_str(),
                    "http-plain" | "https-h1" | "https-h2" | "udp"
                )
                || target.is_some_and(|id| {
                    targets
                        .get(id)
                        .is_none_or(|target| target.family != family || target.branch != branch)
                })
            {
                return Err(error(
                    "full flow identity, family, target or strata mismatch",
                ));
            }
            flows.push(Flow {
                flow: index,
                family,
                branch,
                direction,
                target,
                destinations,
            });
        }
        let udp = flows.iter().any(|row| row.family == "udp");
        if native_hop_ack_witness && !udp {
            return Err(error("native-hop ACK witness requires business UDP"));
        }
        for (family, count) in if udp {
            vec![
                ("http-plain", 16),
                ("https-h1", 16),
                ("https-h2", 16),
                ("udp", 16),
            ]
        } else {
            vec![("http-plain", 24), ("https-h1", 20), ("https-h2", 20)]
        } {
            if flows.iter().filter(|row| row.family == family).count() != count {
                return Err(error("full workload family counts changed"));
            }
            for direction in ["up", "down"] {
                for branch in ["hit", "miss"] {
                    if flows
                        .iter()
                        .filter(|row| {
                            row.family == family
                                && row.direction == direction
                                && row.branch == branch
                        })
                        .count()
                        != count / 4
                    {
                        return Err(error("full workload CN/direction cells must be equal"));
                    }
                }
            }
        }
        let udp_source_base = if value["path"] == WINDOWS_TUN_PATH {
            full_udp::WINDOWS_SOURCE_BASE
        } else {
            full_udp::LEGACY_SOURCE_BASE
        };
        match value.get("udpSourceBasePort") {
            None if value["path"] != WINDOWS_TUN_PATH => (),
            Some(port) if port.as_u64() == Some(u64::from(udp_source_base)) => (),
            _ => {
                return Err(error(
                    "UDP source range differs from frozen platform lane ports",
                ));
            }
        }
        let mitm_ca_sha256 = text(
            value,
            if reference {
                "originCASHA256"
            } else {
                "mitmCASHA256"
            },
        )?;
        if !hex_id(&mitm_ca_sha256, 64) {
            return Err(error("frozen trust anchor hash required"));
        }
        Ok(Self {
            window,
            token,
            mode,
            ca_file: text(value, "caFile")?,
            mitm_ca_sha256,
            original_body: Bytes::from(vec![b'a'; BODY_BYTES]),
            original_sha256: hash(&vec![b'a'; BODY_BYTES]),
            native_sha256: hash(&vec![b'b'; BODY_BYTES]),
            final_sha256: hash(&vec![if reference { b'a' } else { b'c' }; BODY_BYTES]),
            targets,
            flows,
            origins,
            udp,
            udp_source_base,
            preflight,
            reference,
            raw_reference,
            native_hop_ack_witness,
            weak,
            client_ipv4,
            backend: Backend::from_manifest(value)?,
            policy: ThreadPolicy::from_manifest(value)?,
        })
    }

    fn finite_per_cell(&self) -> bool {
        self.preflight && !self.reference && !self.weak
    }

    fn active_seconds(&self) -> u64 {
        if self.weak { WEAK_ACTIVE_SECONDS } else { 60 }
    }

    fn workload_version(&self) -> &'static str {
        if self.weak {
            WEAK_WORKLOAD_VERSION
        } else {
            WORKLOAD_VERSION
        }
    }

    fn slow_read_selected(&self, flow: &Flow) -> bool {
        self.weak
            && flow.direction == "down"
            && self
                .flows
                .iter()
                .find(|row| {
                    row.family == flow.family
                        && row.branch == flow.branch
                        && row.direction == "down"
                })
                .is_some_and(|row| row.flow == flow.flow)
    }
    fn udp_flows(&self) -> Vec<full_udp::Flow> {
        self.flows
            .iter()
            .filter(|row| row.family == "udp")
            .map(|row| {
                let origin = self
                    .origins
                    .iter()
                    .find(|origin| origin.branch == row.branch)
                    .expect("validated CN branch");
                full_udp::Flow {
                    flow: row.flow,
                    branch: row.branch.clone(),
                    direction: row.direction.clone(),
                    client_ipv4: self.client_ipv4,
                    source_base_port: self.udp_source_base,
                    origin: origin.ipv4,
                    base_port: origin.udp_base,
                    destinations: row.destinations,
                }
            })
            .collect()
    }
}

pub(crate) struct NativeSocketPlan {
    pub(crate) client: Ipv4Addr,
    pub(crate) origins: BTreeSet<Ipv4Addr>,
    pub(crate) controls: BTreeSet<std::net::SocketAddr>,
    pub(crate) tcp: Vec<Option<std::net::SocketAddr>>,
    pub(crate) weak_h1_flows: BTreeSet<usize>,
    pub(crate) udp: crate::udp_io::BoundDestinations,
}

pub(crate) fn native_socket_plan(manifest: &Value) -> io::Result<NativeSocketPlan> {
    use std::net::SocketAddr;

    let config = Config::parse(manifest)?;
    let server_backend = if cfg!(windows) {
        "docker-desktop"
    } else {
        "apple-container"
    };
    if !cfg!(target_os = "linux")
        && (config.reference
            || manifest["schemaVersion"] != 1
            || manifest["serverBackend"] != server_backend
            || manifest["fixtureClientIPv4"] != "198.18.0.2"
            || manifest["generatorThreadPolicy"] != "inherit"
            || manifest["generatorTimerBackend"] != "ordinary"
            || !manifest["preflightOnly"].is_boolean()
            || manifest["diagnostic"] != manifest["preflightOnly"])
    {
        return Err(error(
            "native workload requires the exact isolated fixture manifest",
        ));
    }
    Ok(NativeSocketPlan {
        client: config.client_ipv4,
        origins: config.origins.iter().map(|origin| origin.ipv4).collect(),
        controls: config
            .origins
            .iter()
            .map(|origin| origin.control_address)
            .collect(),
        tcp: config
            .flows
            .iter()
            .map(|flow| {
                flow.target.map(|index| {
                    let target = &config.targets[index];
                    SocketAddr::from((target.ipv4, target.port))
                })
            })
            .collect(),
        weak_h1_flows: config
            .flows
            .iter()
            .filter(|flow| {
                config.slow_read_selected(flow)
                    && matches!(flow.family.as_str(), "http-plain" | "https-h1")
            })
            .map(|flow| flow.flow)
            .collect(),
        udp: config
            .udp_flows()
            .into_iter()
            .map(|flow| {
                (
                    flow.source(),
                    (0..flow.destinations)
                        .map(|offset| SocketAddr::from((flow.origin, flow.base_port + offset)))
                        .collect(),
                )
            })
            .collect(),
    })
}

async fn wait_finite_http(
    admission: &Admission,
    deadline: Instant,
    stop: &CancellationToken,
    per_cell: bool,
) -> (Instant, Option<&'static str>) {
    let mut error = None;
    while !admission.ready.load(Ordering::Acquire) {
        tokio::select! {
            biased;
            _ = stop.cancelled() => { error = Some("finite HTTP owner cancelled"); break; }
            _ = sleep_until(deadline) => { error = Some("finite HTTP deadline expired"); break; }
            _ = tokio::time::sleep(Duration::from_millis(1)) => {}
        }
    }
    let finished = Instant::now();
    if per_cell && error.is_none() {
        if finished >= deadline {
            error = Some("finite HTTP deadline expired");
        } else if admission.terminal.load(Ordering::Acquire) {
            error = Some("finite HTTP owner terminated");
        }
    }
    (finished, error)
}

async fn http_flow(
    mut connection: FlowConnection,
    config: Arc<Config>,
    flow: Flow,
    mut slots: mpsc::Receiver<Slot>,
    admission: Arc<Admission>,
    start: Instant,
    active_end: Instant,
    drain_end: Instant,
    stop: CancellationToken,
) -> Value {
    let tls = connection.tls.clone();
    let target = &config.targets[flow.target.unwrap()];
    let mut attempted = 0_u64;
    let mut admitted = 0_u64;
    let mut boundary_not_admitted = 0_u64;
    let mut submitted = 0_u64;
    let mut boundary_submitted = 0_u64;
    let mut failed_before_admission = 0_u64;
    let mut failed_before_submitted = 0_u64;
    let mut attempt_delivered = 0_u64;
    let mut last_boundary_not_admitted = None;
    let mut completed = 0_u64;
    let mut sent = 0_u64;
    let mut delivered = 0_u64;
    let mut active = 0_u64;
    let mut raw_active = 0_u64;
    let mut native_only = 0_u64;
    let mut fallback = 0_u64;
    let mut boundary = 0_u64;
    let mut uncertain = 0_u64;
    let mut source_valid = true;
    let mut stage_valid = true;
    let mut original_url = true;
    let mut errors = Vec::new();
    let mut error_count = 0_u64;
    let mut semantic_errors = 0_u64;
    let mut terminal_errors = 0_u64;
    let mut last_terminal_error = None;
    let mut last_terminal_observation = None;
    let mut response_frames = 0_u64;
    let mut non_200_responses = 0_u64;
    let mut control_response_bytes = 0_u64;
    let mut last_receipt = None;
    let mut seen = vec![0_u8; 262144 / 8];
    let mut complete = seen.clone();
    let mut receipts = Sha256::new();
    let mut raw_sent = 0_u64;
    let mut raw_received = 0_u64;
    let mut raw_active_received = 0_u64;
    let mut raw_active_sent = 0_u64;
    let mut raw_outside_sent = 0_u64;
    let mut raw_outside_received = 0_u64;
    let slow_selected = config.slow_read_selected(&flow);
    let mut slow_batches = Vec::new();
    let mut slow_samples = Vec::new();
    let mut phase_completed = [0_u64; 4];
    while let Some(slot) = tokio::select! {_=stop.cancelled()=>None,slot=slots.recv()=>slot} {
        let now = Instant::now();
        if now < start + Duration::from_nanos(slot.scheduled_ns) || now >= active_end {
            boundary += 1;
            admission.ready.store(true, Ordering::Release);
            continue;
        }
        attempted += 1;
        let elapsed = now.saturating_duration_since(start).as_secs();
        let slow = if slow_selected && (20..80).contains(&elapsed) {
            let batch = (elapsed - 20) / 10;
            if slow_batches.last() == Some(&batch) {
                None
            } else {
                slow_batches.push(batch);
                Some(SlowRead::new(
                    start,
                    start + Duration::from_secs(80),
                    now,
                    batch,
                ))
            }
        } else {
            None
        };
        let request_end = if config.finite_per_cell() {
            (start + Duration::from_nanos(slot.scheduled_ns) + FINITE_CELL_TIMEOUT).min(drain_end)
        } else {
            drain_end
        };
        let observation = connection
            .exchange_with_read_pace(
                &config,
                &flow,
                target,
                slot.sequence,
                false,
                Some(active_end),
                request_end,
                &stop,
                slow,
            )
            .await;
        if let Some(slow) = observation.slow.as_ref() {
            slow_samples.push(slow.receipt());
        }
        submitted += observation.sent;
        if !config.raw_reference {
            receipts.update(slot.sequence.to_be_bytes());
            receipts.update(serde_json::to_vec(&observation.value()).unwrap_or_default());
        }
        raw_sent += observation.raw_sent_bytes;
        raw_active_sent += observation.active_sent;
        raw_outside_sent += observation.outside_sent;
        if flow.direction == "down" {
            raw_received += observation.raw_received_bytes;
            raw_active_received += observation.active_received;
            raw_outside_received += observation.outside_received;
        }
        if observation.boundary_not_admitted(&flow.direction) {
            boundary_not_admitted += 1;
            boundary_submitted += observation.sent;
            let finished = Instant::now();
            let mut retained = observation.value();
            retained["sequence"] = json!(slot.sequence);
            retained["startedOffsetNS"] = json!(
                now.saturating_duration_since(start)
                    .as_nanos()
                    .min(u128::from(u64::MAX)) as u64
            );
            retained["finishedOffsetNS"] = json!(
                finished
                    .saturating_duration_since(start)
                    .as_nanos()
                    .min(u128::from(u64::MAX)) as u64
            );
            last_boundary_not_admitted = Some(retained);
            admission.ready.store(true, Ordering::Release);
            break;
        }
        // Local complete submission and independent delivery are separate evidence.
        // Failed pre-admission attempts retain their bytes and original hard failure.
        let entity_admitted = observation.body_submission_complete;
        let actual_delivered = if flow.direction == "up" {
            observation.delivered_body
        } else {
            observation.raw
        };
        attempt_delivered += actual_delivered;
        if entity_admitted {
            admitted += 1;
            sent += observation.sent;
            delivered += actual_delivered;
            seen[slot.sequence as usize / 8] |= 1 << (slot.sequence % 8);
        } else {
            failed_before_admission += 1;
            failed_before_submitted += observation.sent;
        }
        raw_active += if flow.direction == "up" {
            observation.origin_active
        } else {
            observation.active_received
        };
        active += observation.active_final;
        uncertain += observation.boundary_uncertain;
        response_frames += u64::from(observation.protocol_complete);
        non_200_responses += u64::from(
            observation
                .response_status
                .is_some_and(|status| status != 200),
        );
        control_response_bytes += observation.control_bytes;
        if observation.native_only {
            native_only += if flow.direction == "up" {
                observation.origin_active
            } else {
                observation.active_received
            };
        }
        if observation.raw_fallback {
            fallback += if flow.direction == "up" {
                observation.origin_active
            } else {
                observation.active_received
            };
        }
        if entity_admitted {
            source_valid &= observation.source_valid;
            stage_valid &= observation.stage_valid;
            original_url &= observation.original_url_verified;
        }
        if entity_admitted && observation.complete && observation.final_valid {
            completed += 1;
            complete[slot.sequence as usize / 8] |= 1 << (slot.sequence % 8);
            if config.weak {
                let elapsed = Instant::now().saturating_duration_since(start).as_secs();
                phase_completed[if elapsed < 20 {
                    0
                } else if elapsed < 80 {
                    1
                } else if elapsed < 110 {
                    2
                } else {
                    3
                }] += 1;
            }
        }
        if let Some(receipt) = observation.receipt.clone() {
            last_receipt = Some(receipt);
        }
        if let Some(failure) = observation.error {
            error_count += 1;
            if errors.len() < 16 {
                errors.push(failure.chars().take(256).collect::<String>());
            }
            if observation.terminal {
                let finished = Instant::now();
                terminal_errors += 1;
                last_terminal_error = Some(failure.chars().take(256).collect::<String>());
                last_terminal_observation = Some(json!({
                    "sequence":slot.sequence,"headerCommitted":observation.header_committed,
                    "sentBodyBytes":observation.sent,"protocolComplete":observation.protocol_complete,
                    "responseStatus":observation.response_status,
                    "startedOffsetNS":now.saturating_duration_since(start).as_nanos().min(u128::from(u64::MAX)) as u64,
                    "finishedOffsetNS":finished.saturating_duration_since(start).as_nanos().min(u128::from(u64::MAX)) as u64,
                    "durationNS":finished.saturating_duration_since(now).as_nanos().min(u128::from(u64::MAX)) as u64}));
                if config.weak {
                    admission.ready.store(true, Ordering::Release);
                    continue;
                }
                admission.terminal.store(true, Ordering::Release);
                admission.ready.store(true, Ordering::Release);
                break;
            }
            semantic_errors += 1;
        }
        admission.ready.store(true, Ordering::Release);
    }
    let driver = connection.close().await;
    let mut value = json!({"flow":flow.flow,"family":flow.family,"cnBranch":flow.branch,"direction":flow.direction,
        "httpAdmissionPolicy":"complete-body-boundary-v2",
        "attemptedRequests":attempted,"requests":admitted,"completed":completed,
        "boundaryNotAdmittedRequests":boundary_not_admitted,
        "failedBeforeAdmissionRequests":failed_before_admission,"attemptFailures":error_count,
        "submittedBodyBytes":submitted,"boundaryNotAdmittedBodyBytes":boundary_submitted,
        "failedBeforeAdmissionBodyBytes":failed_before_submitted,"attemptDeliveredBytes":attempt_delivered,
        "lastBoundaryNotAdmitted":last_boundary_not_admitted,
        "sentBodyBytes":sent,"deliveredBytes":delivered,
        "verifiedFinalActiveBytes":active,"rawActiveReceivedBytes":raw_active,"nativeOnlyActiveBytes":native_only,
        "fallbackActiveBytes":fallback,"boundaryUncertainBytes":uncertain,"boundaryErrors":boundary,
        "sourceValid":source_valid&&admitted>0,"stageValid":stage_valid&&admitted>0,
        "originalURLSelectionVerified":original_url&&admitted>0,
        "payloadValid":error_count==0&&failed_before_admission==0&&completed==admitted&&admitted>0,
        "protocolCompleteResponses":response_frames,"non200Responses":non_200_responses,
        "controlResponseBytes":control_response_bytes,"errorCount":error_count,
        "semanticErrorCount":semantic_errors,"terminalErrorCount":terminal_errors,
        "lastTerminalError":last_terminal_error,"lastTerminalObservation":last_terminal_observation,
        "errorSampleLimit":16,"errorSamplesTruncated":error_count>errors.len() as u64,
        "seenSHA256":hash(&seen),"completeSHA256":hash(&complete),
        "receiptSHA256":digest_text(receipts.finalize()),"lastOriginReceipt":last_receipt,
        "errors":errors,"tls":tls,"driver":driver});
    if config.weak {
        value["verifiedCompletionPhases"] = json!({"clean":phase_completed[0],"weak":phase_completed[1],
            "recovery":phase_completed[2],"drain":phase_completed[3]});
        if slow_selected {
            value["slowRead"] = json!({"attemptedBatchIndices":slow_batches,"samples":slow_samples,
                "h2InitialStreamReceiveCreditBytes":if flow.family == "https-h2" { Some(16 * 1024) } else { None }});
        }
    }
    if config.raw_reference {
        value["referenceMeasurementPolicy"] = json!(RAW_REFERENCE_POLICY);
        value["contentChecked"] = json!(false);
        value["rawIO"] = json!({"actualSentBytes":raw_sent,"actualReceivedBytes":raw_received,
            "activeSentBytes":raw_active_sent,"activeReceivedBytes":raw_active_received,
            "outsideWindowSentBytes":raw_outside_sent,"outsideWindowReceivedBytes":raw_outside_received});
    }
    value
}

struct ClockBoundaryOwner {
    stop: CancellationToken,
    thread: Option<std::thread::JoinHandle<io::Result<BTreeMap<String, Value>>>>,
}

impl ClockBoundaryOwner {
    fn start(
        controls: &[Control],
        registrations: &[Value],
        edges: [Instant; 3],
        endpoints: Option<ClockBoundaryEndpoints>,
        parent_stop: &CancellationToken,
    ) -> io::Result<Self> {
        let jobs = controls
            .iter()
            .zip(registrations)
            .map(|(control, registration)| {
                let origin = &registration["start"];
                let times = ["start_mono_ns", "active_end_mono_ns", "seal_mono_ns"]
                    .map(|key| origin[key].as_u64());
                (control.clone(), times)
            })
            .collect::<Vec<_>>();
        let stop = parent_stop.child_token();
        let worker_stop = stop.clone();
        let thread = std::thread::Builder::new()
            .name("mac-origin-clock".into())
            .spawn(move || {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()?
                    .block_on(async move {
                        let mut observations = JoinSet::new();
                        for (control, times) in jobs {
                            let stop = worker_stop.clone();
                            observations.spawn(async move {
                                let mut proof = serde_json::Map::new();
                                for ((name, scheduled), origin) in ["start", "activeEnd", "drainEnd"]
                                    .into_iter()
                                    .zip(edges)
                                    .zip(times)
                                {
                                    if let Some(origin_ns) = origin {
                                        let sample = tokio::select! {
                                            _ = stop.cancelled() => break,
                                            value = control.sample_boundary(scheduled, origin_ns, endpoints) => value,
                                        };
                                        proof.insert(name.to_owned(), sample);
                                    }
                                }
                                (control.branch, Value::Object(proof))
                            });
                        }
                        let mut proof = BTreeMap::new();
                        while let Some(observation) = observations.join_next().await {
                            let (branch, edges) = observation
                                .map_err(|_| error("clock boundary sampling task failed"))?;
                            proof.insert(branch, edges);
                        }
                        Ok(proof)
                    })
            })?;
        Ok(Self {
            stop,
            thread: Some(thread),
        })
    }

    fn finish(mut self) -> io::Result<BTreeMap<String, Value>> {
        self.thread
            .take()
            .unwrap()
            .join()
            .map_err(|_| error("clock boundary owner panicked"))?
    }
}

impl Drop for ClockBoundaryOwner {
    fn drop(&mut self) {
        self.stop.cancel();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Execute only the caller's frozen owned packet fixture. This function does
/// not create a TUN, alter host networking, or substitute any alternate path.
pub async fn run(
    manifest: &Value,
    dialer: Dialer,
    stop: CancellationToken,
    mut dns: Option<UdpIo>,
    mut business: Option<UdpIo>,
    control_dialer: Option<ControlDialer>,
    clock_boundaries: Option<ClockBoundaryEndpoints>,
) -> io::Result<Value> {
    let config = Arc::new(Config::parse(manifest)?);
    if !config.reference && control_dialer.is_none() {
        return Err(error(
            "Vole origin control requires an explicit out-of-tunnel socket dialer",
        ));
    }
    let owned_stop = stop.child_token();
    let epoch = Instant::now();
    let mut connections = Vec::<(Flow, FlowConnection)>::new();
    let mut preparation = json!({});
    let mut controls = Vec::new();
    let setup = async {
        let dns_io = dns
            .as_mut()
            .ok_or_else(|| error("full workload requires dedicated DNS packet I/O"))?;
        preparation["businessDNS"] = dns::prime(
            dns_io,
            &config.targets,
            config.client_ipv4,
            &owned_stop,
            config.raw_reference,
        )
        .await?;
        preparation["businessDNS"]["path"] = manifest["path"].clone();
        let prepared = if config.raw_reference {
            crate::compound_dns::observe_preparation(manifest, dns_io, &owned_stop, false).await?
        } else {
            crate::compound_dns::prepare(manifest, dns_io, &owned_stop).await
        };
        preparation["pressureDNS"] =
            json!({"prepared":prepared,"queries":1,"notFormalDNSAcceptance":true});
        if !prepared && !config.raw_reference {
            return Err(error("independent pressure DNS finite preparation failed"));
        }
        let mut opening = JoinSet::new();
        for flow in config.flows.iter().filter(|row| row.family != "udp") {
            let flow = flow.clone();
            let config = config.clone();
            let dialer = dialer.clone();
            let stop = owned_stop.clone();
            opening.spawn(async move {
                let target = &config.targets[flow.target.unwrap()];
                let connection = Connection::open(&config, &flow, target, &dialer, &stop).await?;
                Ok::<_, io::Error>((flow, FlowConnection::new(connection, Some(dialer))))
            });
        }
        let mut opening_error = None;
        while let Some(result) = opening.join_next().await {
            match result {
                Ok(Ok(pair)) => connections.push(pair),
                Ok(Err(error)) => {
                    opening_error = Some(error);
                }
                Err(_) => {
                    opening_error = Some(error("HTTP setup owner panicked"));
                }
            }
        }
        if let Some(error) = opening_error {
            return Err(error);
        }
        for origin in &config.origins {
            let mut control = Control::new(
                origin.branch.clone(),
                origin.control_address,
                origin.control_token.clone(),
                epoch,
                control_dialer.clone(),
            )?;
            control.sample_clock().await?;
            controls.push(control);
        }
        Ok::<_, io::Error>(())
    }
    .await;
    if let Err(failure) = setup {
        owned_stop.cancel();
        let mut closed = Vec::new();
        for (_, connection) in connections {
            closed.push(connection.close().await);
        }
        return Ok(
            json!({"schemaVersion":1,"workloadVersion":config.workload_version(),"status":"PREPARATION_ERROR",
            "formalWindow":false,"error":failure.to_string(),"preparation":preparation,"drivers":closed,
            "evidence":{},"originCleanupRequired":true}),
        );
    }
    let start = Instant::now() + Duration::from_secs(8);
    let active_end = start + Duration::from_secs(config.active_seconds());
    let drain_end = active_end + Duration::from_secs(10);
    let udp_flows = config.udp_flows();
    let native_hop_ack_witness = config
        .native_hop_ack_witness
        .then(|| Arc::new(full_udp::NativeHopWitness::new(&udp_flows)));
    let wire = full_udp::Wire::new(&config.window, &config.token)?
        .with_raw_measurement(config.raw_reference);
    #[cfg(target_os = "linux")]
    if config.raw_reference && config.udp {
        business
            .as_ref()
            .ok_or_else(|| error("raw UDP owner missing"))?
            .enable_raw_measurement(start, active_end, drain_end, wire.clone(), &udp_flows)?;
    }
    let mut origin_start = Vec::new();
    let mut preparation_errors = Vec::new();
    for control in &controls {
        let expected_source_ipv4 = config
            .origins
            .iter()
            .find(|origin| origin.branch == control.branch)
            .ok_or_else(|| error("missing exact origin source expectation"))?
            .expected_source_ipv4;
        let registration=udp_flows.iter().filter(|row|row.branch==control.branch).map(|row|json!({
            "flow":row.flow,"branch":row.branch,"direction":row.direction,"destinations":row.destinations,
            "client_endpoint":row.source().to_string()})).collect();
        match control
            .start(
                &config.window,
                &config.token,
                &config.mode,
                start,
                registration,
                expected_source_ipv4,
                config.preflight,
                config.raw_reference.then_some(RAW_REFERENCE_POLICY),
                config.active_seconds(),
            )
            .await
        {
            Ok(value) => origin_start.push(
                json!({"cnBranch":control.branch,"start":value,"clock":control.clock.receipt()}),
            ),
            Err(failure) => preparation_errors.push(failure.to_string()),
        }
    }
    if preparation_errors.is_empty() {
        // Finite preparation proves each connection before the timed workload.
        // Do not admit all 48/64 bodies into the shared workspace in one burst.
        // The formal workload still uses the unchanged independent pacer.
        let mut rows = Vec::new();
        for (flow, connection) in &mut connections {
            let target = &config.targets[flow.target.unwrap()];
            let observation = connection
                .exchange(
                    &config,
                    flow,
                    target,
                    262143,
                    true,
                    None,
                    start,
                    &owned_stop,
                )
                .await;
            if (!config.raw_reference && !observation.final_valid)
                || !observation.complete
                || observation.terminal
                || observation.error.is_some()
            {
                preparation_errors.push(format!(
                    "flow {} finite HTTP prepare: {}",
                    flow.flow,
                    observation.error.as_deref().unwrap_or("incomplete")
                ));
            }
            rows.push(
                json!({"flow":flow.flow,"observation":observation.value(),"tls":connection.tls}),
            );
        }
        preparation["http"] = json!(rows);
        if config.udp {
            match business.as_mut() {
                Some(io) => match full_udp::prepare(io, &wire, &udp_flows, &owned_stop).await {
                    Ok(value) => preparation["udp"] = value,
                    Err(failure) => preparation_errors.push(failure.to_string()),
                },
                None => preparation_errors.push("business UDP packet receiver unavailable".into()),
            }
        }
        for control in &controls {
            match control
                .window_request("GET", &config.window, "barrier")
                .await
            {
                Ok(value) if value["ready"] == true => {}
                Ok(_) => preparation_errors.push(format!(
                    "{} origin association barrier not ready",
                    control.branch
                )),
                Err(failure) => preparation_errors.push(failure.to_string()),
            }
        }
    }
    if Instant::now() >= start {
        preparation_errors.push("preparation crossed common active start".into());
    }
    let mut measurement_barrier = Value::Null;
    if preparation_errors.is_empty() {
        match crate::full_control::measurement_barrier(manifest, &config.window, start) {
            Ok(record) => {
                preparation["measurementBarrier"] = record.clone();
                measurement_barrier = record;
                if Instant::now() >= start {
                    preparation_errors
                        .push("measurement barrier publication crossed active start".into());
                }
            }
            Err(failure) => preparation_errors.push(failure.to_string()),
        }
    }
    if !preparation_errors.is_empty() {
        owned_stop.cancel();
        let mut closed = Vec::new();
        for (_, connection) in connections {
            closed.push(connection.close().await);
        }
        return Ok(
            json!({"schemaVersion":1,"workloadVersion":config.workload_version(),"status":"PREPARATION_ERROR",
            "formalWindow":false,"errors":preparation_errors,"preparation":preparation,"originStart":origin_start,
            "activeStartUnixNS":measurement_barrier["activeStartUnixNS"],
            "activeStartUncertaintyNS":measurement_barrier["uncertaintyNS"],
            "drivers":closed,"evidence":{},"originCleanupRequired":true}),
        );
    }
    let attest_boundaries = !config.preflight && !config.reference;
    let boundary_owner = attest_boundaries.then(|| {
        ClockBoundaryOwner::start(
            &controls,
            &origin_start,
            [start, active_end, drain_end],
            clock_boundaries,
            &owned_stop,
        )
    });
    let mut pacer = None;
    let mut diagnostic_senders = Vec::new();
    let mut udp_final_slots = Vec::new();
    let (admissions, receivers) = if config.preflight {
        let admissions = (0..64)
            .map(|_| {
                Arc::new(Admission {
                    ready: std::sync::atomic::AtomicBool::new(true),
                    terminal: std::sync::atomic::AtomicBool::new(false),
                })
            })
            .collect::<Vec<_>>();
        let (senders, receivers): (Vec<_>, Vec<_>) = (0..64).map(|_| mpsc::channel(1)).unzip();
        diagnostic_senders = senders;
        (admissions, receivers)
    } else {
        let specs = config
            .flows
            .iter()
            .map(|row| FlowSpec {
                flow: row.flow,
                family: row.family.clone(),
                branch: row.branch.clone(),
                direction: row.direction.clone(),
            })
            .collect();
        match Pacer::start(
            specs,
            config.udp,
            start.into_std(),
            config.backend,
            config.policy,
            config.weak,
        ) {
            Ok(parts) => {
                udp_final_slots = parts.udp_final_slots;
                pacer = Some(parts.owner);
                (parts.admissions, parts.receivers)
            }
            Err(failure) => {
                owned_stop.cancel();
                for (_, connection) in connections {
                    let _ = connection.close().await;
                }
                return Ok(
                    json!({"status":"PREPARATION_ERROR","formalWindow":false,"error":failure.to_string(),
                        "activeStartUnixNS":measurement_barrier["activeStartUnixNS"],
                        "activeStartUncertaintyNS":measurement_barrier["uncertaintyNS"],
                        "evidence":{},"originCleanupRequired":true}),
                );
            }
        }
    };
    let mut receivers: Vec<_> = receivers.into_iter().map(Some).collect();
    let per_cell = config.finite_per_cell();
    let observed_end = if per_cell {
        // One bound per serial HTTP cell, then one bound for the UDP proof.
        start + FINITE_CELL_TIMEOUT * (FINITE_HTTP_CELLS + 1)
    } else if config.preflight {
        start + FINITE_LATENCY_WARNING
    } else {
        drain_end
    };
    let mut udp_receiver = None;
    let mut udp_senders = None;
    let (udp_deadline_tx, udp_deadline_rx) = (per_cell && config.udp)
        .then(tokio::sync::oneshot::channel)
        .unzip();
    if config.udp {
        let io = business.take().unwrap();
        let sender = io.sender();
        udp_receiver = Some(full_udp::start_receiver(
            io,
            wire.clone(),
            udp_flows.clone(),
            start,
            active_end,
            observed_end,
            owned_stop.clone(),
            native_hop_ack_witness.clone(),
            udp_deadline_rx,
        ));
        let sender_stop = owned_stop.child_token();
        let mut sender_jobs = Vec::with_capacity(8);
        for flow in &udp_flows {
            if flow.direction == "up" {
                let planned_final = udp_final_slots
                    .iter()
                    .position(|(id, _)| *id == flow.flow)
                    .map(|index| udp_final_slots.swap_remove(index).1);
                sender_jobs.push(full_udp::sender_job_planned(
                    sender.clone(),
                    wire.clone(),
                    flow.clone(),
                    receivers[flow.flow].take().unwrap(),
                    admissions[flow.flow].clone(),
                    start,
                    active_end,
                    sender_stop.clone(),
                    planned_final,
                    native_hop_ack_witness.clone(),
                ));
            }
        }
        drop(udp_final_slots); // Transfer only eight plans; no retained shared table.
        udp_senders = Some(full_udp::SenderGroup::start(
            sender_jobs,
            sender_stop,
            config.policy,
        ));
    }
    let mut http_tasks = JoinSet::new();
    for (flow, connection) in connections.drain(..) {
        let receiver = receivers[flow.flow].take().unwrap();
        let admission = admissions[flow.flow].clone();
        http_tasks.spawn(http_flow(
            connection,
            config.clone(),
            flow,
            receiver,
            admission,
            start,
            active_end,
            if config.preflight {
                observed_end
            } else {
                drain_end
            },
            owned_stop.clone(),
        ));
    }
    let dns_owner = if config.preflight {
        None
    } else {
        match crate::compound_dns::DnsTask::start(
            manifest.clone(),
            dns.take().unwrap(),
            start,
            active_end,
            drain_end,
            owned_stop.clone(),
        ) {
            Ok(owner) => Some(owner),
            Err(_) => {
                owned_stop.cancel();
                None
            }
        }
    };
    if config.preflight {
        tokio::select! {_=owned_stop.cancelled()=>{},_=sleep_until(start)=>{}}
        let mut cells = BTreeSet::new();
        let mut released_http = 0;
        let mut errors = Vec::new();
        let mut timings = Vec::new();
        let mut http_elapsed = Duration::ZERO;
        'finite: for flow in &config.flows {
            let selected = if flow.family == "udp" {
                flow.direction == "up"
            } else {
                cells.insert((
                    flow.family.clone(),
                    flow.branch.clone(),
                    flow.direction.clone(),
                ))
            };
            if selected {
                let http = flow.family != "udp";
                let released_at = Instant::now();
                let deadline = if per_cell && http {
                    (released_at + FINITE_CELL_TIMEOUT).min(observed_end)
                } else {
                    observed_end
                };
                if http && !admissions[flow.flow].ready.swap(false, Ordering::AcqRel) {
                    errors.push("finite HTTP owner was already busy");
                    break;
                }
                if diagnostic_senders[flow.flow]
                    .try_send(Slot {
                        sequence: 0,
                        scheduled_ns: if per_cell && http {
                            released_at.saturating_duration_since(start).as_nanos() as u64
                        } else {
                            0
                        },
                    })
                    .is_err()
                {
                    errors.push("finite admission channel failed");
                    break;
                }
                if http {
                    released_http += 1;
                    // This is a finite functional check, not a pressure burst.
                    // Prove one cell before admitting the next into the shared
                    // body workspace. Timed windows still use the exact pacer.
                    let (finished, wait_error) =
                        wait_finite_http(&admissions[flow.flow], deadline, &owned_stop, per_cell)
                            .await;
                    if per_cell {
                        http_elapsed = finished.saturating_duration_since(start);
                        timings.push(json!({"flow":flow.flow,"family":flow.family,"cnBranch":flow.branch,
                            "direction":flow.direction,"startedOffsetNS":released_at.saturating_duration_since(start).as_nanos() as u64,
                            "finishedOffsetNS":http_elapsed.as_nanos() as u64,
                            "elapsedNS":finished.saturating_duration_since(released_at).as_nanos() as u64,
                            "waitError":wait_error}));
                    }
                    if let Some(reason) = wait_error {
                        errors.push(reason);
                        break 'finite;
                    }
                }
            }
        }
        preparation["diagnosticAdmission"] = json!({"serialHTTPCells":true,
            "releasedHTTPCells":released_http,"errors":errors,
            "formalPacerUsed":false,"sustainedRateQualified":false});
        if per_cell {
            preparation["diagnosticAdmission"]["timing"] = json!({
                "policy":"finite-cell-timing-v2","cellTimeoutMS":FINITE_CELL_TIMEOUT.as_millis() as u64,
                "warningThresholdMS":FINITE_LATENCY_WARNING.as_millis() as u64,"cells":timings,
                "totalElapsedNS":http_elapsed.as_nanos() as u64,"latencyWarning":http_elapsed > FINITE_LATENCY_WARNING});
        }
        drop(diagnostic_senders);
        if let Some(tx) = udp_deadline_tx {
            let _ = tx.send(Instant::now() + FINITE_CELL_TIMEOUT);
        }
    }
    let mut http_rows = Vec::new();
    while let Some(result) = http_tasks.join_next().await {
        match result {
            Ok(row) => http_rows.push(row),
            Err(_) => http_rows
                .push(json!({"error":"HTTP flow owner join failed","driver":{"joined":false}})),
        }
    }
    let (udp_send_rows, udp_sender_runtime) = match udp_senders {
        Some(owner) => owner.finish().await,
        None => (
            Vec::new(),
            json!({"notApplicable":true,"healthy":true,"nativeThreadCreated":false}),
        ),
    };
    let udp_received = match udp_receiver {
        Some(owner) => owner
            .await
            .unwrap_or_else(|_| json!({"joined":false,"error":"UDP receiver owner join failed"})),
        None => json!({"notApplicable":true}),
    };
    let dns_result = match dns_owner {
        Some(owner) => owner.finish().await,
        None => {
            json!({"preflightOnly":config.preflight,"formalDNSMeasured":false,"preparation":preparation["pressureDNS"]})
        }
    };
    let pacing = match pacer {
        Some(owner) => owner.finish(),
        None => {
            json!({"preflightOnly":true,"businessPacerStarted":false,"formalInputQualified":false})
        }
    };
    if !config.preflight {
        tokio::select! {_=owned_stop.cancelled()=>{},_=sleep_until(drain_end+Duration::from_millis(20))=>{}}
    }
    let (mut boundary_observations, boundary_error) = match boundary_owner {
        Some(owner) => match owner.and_then(ClockBoundaryOwner::finish) {
            Ok(proof) => (proof, None),
            Err(failure) => (BTreeMap::new(), Some(failure.to_string())),
        },
        None => (BTreeMap::new(), None),
    };
    let mut origin_receipts = Vec::new();
    for control in &mut controls {
        let clock_error = control
            .sample_clock_after_window(attest_boundaries, clock_boundaries)
            .await
            .err()
            .map(|failure| failure.to_string());
        let operation = if config.preflight { "stats" } else { "seal" };
        let method = if config.preflight { "GET" } else { "POST" };
        // Sealing uses the origin's original monotonic deadline. Keep its
        // actual counters even when the independent post-window clock check fails.
        let mut result = json!({"cnBranch":control.branch,"clock":control.clock.receipt(),"clockError":clock_error,"sealError":null});
        match control
            .window_request(method, &config.window, operation)
            .await
        {
            Ok(receipt) => result["receipt"] = receipt,
            Err(failure) => {
                result["sealError"] = json!(failure.to_string());
                result["error"] = result["sealError"].clone();
            }
        }
        if let Some(observations) = boundary_observations.remove(&control.branch) {
            result["clockBoundaries"] = observations;
        }
        origin_receipts.push(result);
    }
    let mut evidence = report::evidence(
        &config,
        &http_rows,
        &udp_send_rows,
        &udp_received,
        &dns_result,
        &pacing,
        &origin_receipts,
    );
    evidence["input"]["ownerReceiptsValid"] = json!(
        evidence["input"]["ownerReceiptsValid"] == true && udp_sender_runtime["healthy"] == true
    );
    evidence["input"]["udpSenderRuntimeOwner"] = udp_sender_runtime.clone();
    if attest_boundaries {
        // The collector binds the monotonic edge samples to the sealed receipts.
        evidence["input"]["clockMappingValid"] = Value::Null;
        evidence["originAccounting"]["clockMappingValid"] = Value::Null;
    }
    let joined = http_rows.iter().all(|row| row["driver"]["joined"] == true)
        && udp_send_rows.iter().all(|row| row["joined"] == true)
        && udp_sender_runtime["healthy"] == true
        && (!config.udp || udp_received["joined"] == true);
    let strict_preflight_pass = config.preflight
        && joined
        && preparation["diagnosticAdmission"]["releasedHTTPCells"] == 12
        && preparation["diagnosticAdmission"]["errors"]
            .as_array()
            .is_some_and(Vec::is_empty)
        && http_rows
            .iter()
            .filter(|row| row["requests"].as_u64().unwrap_or(0) > 0)
            .count()
            == 12
        && http_rows
            .iter()
            .filter(|row| row["requests"].as_u64().unwrap_or(0) > 0)
            .all(|row| {
                row["payloadValid"] == true
                    && row["stageValid"] == true
                    && row["sourceValid"] == true
            })
        && (!config.udp
            || (udp_received["invalidRecords"] == 0
                && udp_received["sourceErrors"] == 0
                && udp_received["flows"].as_array().is_some_and(|rows| {
                    rows.len() == 16
                        && rows.iter().all(|row| {
                            if row["direction"] == "down" {
                                row["uniqueValidReceivedPackets"] == 1
                            } else {
                                row["upAcknowledgementsControlOnly"].as_u64().unwrap_or(0) > 0
                            }
                        })
                })
                && udp_send_rows.len() == 8
                && udp_send_rows
                    .iter()
                    .all(|row| row["sentPackets"] == 1 && row["sendErrors"] == 0)));
    let preflight_pass = if config.raw_reference {
        config.preflight
            && joined
            && preparation["diagnosticAdmission"]["releasedHTTPCells"] == 12
            && preparation["diagnosticAdmission"]["errors"]
                .as_array()
                .is_some_and(Vec::is_empty)
            && http_rows
                .iter()
                .filter(|row| row["requests"].as_u64().unwrap_or(0) > 0)
                .count()
                == 12
            && http_rows
                .iter()
                .filter(|row| row["requests"].as_u64().unwrap_or(0) > 0)
                .all(|row| row["protocolCompleteResponses"].as_u64().unwrap_or(0) > 0)
            && (!config.udp
                || (udp_send_rows.len() == 8
                    && udp_send_rows
                        .iter()
                        .all(|row| row["sentPackets"] == 1 && row["sendErrors"] == 0)))
    } else {
        strict_preflight_pass
    };
    let mut result = json!({"schemaVersion":1,"workloadVersion":config.workload_version(),"windowID":config.window,
        "processingMode":config.mode,"referenceClient":if config.reference{json!("mihomo")}else{Value::Null},
        "referenceForProcessingMode":if config.reference{manifest["referenceForProcessingMode"].clone()}else{Value::Null},
        "formalWindow":!config.preflight,
        "status":if config.preflight{if preflight_pass{"PREFLIGHT_PASSED"}else{"PREFLIGHT_FAILED"}}else{"MEASURED"},
        "preflightOnly":config.preflight,"preparation":preparation,"originStart":origin_start,
        "activeStartUnixNS":measurement_barrier["activeStartUnixNS"],
        "activeStartUncertaintyNS":measurement_barrier["uncertaintyNS"],
        "httpFlows":http_rows,"udpSendFlows":udp_send_rows,"udpReceiver":udp_received,
        "dns":dns_result,"pacing":pacing,"originReceipts":origin_receipts,"udpSenderRuntimeOwner":udp_sender_runtime,
        "owners":{"joined":joined,"stopObserved":owned_stop.is_cancelled(),"originProcessCleanupOwner":"root"},
        "evidence":evidence,"acceptanceScope":if config.reference{
            "Linux real-TUN raw protocol reference; explicit platform/stack/scheduler differences"
        }else if manifest["path"] == LINUX_TUN_PATH {
            "Linux real-TUN Vole strict rewrite workload; finite preflight is diagnostic"
        }else if manifest["path"] == OPENWRT_TUN_PATH {
            "OpenWrt 25 LAN through Vole real TUN; finite preflight is diagnostic"
        }else if manifest["path"] == WINDOWS_TUN_PATH {
            "Windows UWP VPN; finite preflight is diagnostic"
        }else if manifest["path"] == ANDROID_TUN_PATH {
            "Android VpnService TUN; finite preflight is diagnostic"
        }else{"macOS NE real-TUN workload; finite preflight is diagnostic"}});
    if config.weak {
        result["weakNetwork"] = manifest["weakNetwork"].clone();
    }
    if attest_boundaries {
        let control = &controls[0];
        result["clockWindow"] = json!({"activeStartNS":control.local_ns(start),
            "activeEndNS":control.local_ns(active_end),"drainEndNS":control.local_ns(drain_end)});
        if let Some(failure) = boundary_error {
            result["clockBoundaryError"] = json!(failure);
        }
    }
    if config.raw_reference {
        result["referenceMeasurementPolicy"] = json!(RAW_REFERENCE_POLICY);
        result["contentChecked"] = json!(false);
    }
    if let Some(witness) = native_hop_ack_witness {
        let mut receipt = witness.receipt(
            udp_sender_runtime["healthy"] == true
                && udp_received["joined"] == true
                && udp_received["interrupted"] == false
                && udp_received["fixedDrainObserved"] == true,
        );
        for key in ["runID", "windowID", "acceptanceWindowID", "profileID"] {
            receipt[key] = manifest[key].clone();
        }
        receipt["processingMode"] = manifest["mode"].clone();
        result["nativeHopAckWitness"] = receipt;
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clock_boundary_owner_cancels_and_joins_before_future_edge() {
        let started = Instant::now();
        let future = started + Duration::from_secs(10);
        let control = Control::new(
            "hit".into(),
            "192.168.0.2:28200".parse().unwrap(),
            "a".repeat(64),
            started,
            None,
        )
        .unwrap();
        let owner = ClockBoundaryOwner::start(
            &[control],
            &[json!({"start":{"start_mono_ns":1}})],
            [future; 3],
            None,
            &CancellationToken::new(),
        )
        .unwrap();
        drop(owner);
        assert!(Instant::now() + Duration::from_secs(2) < future);
    }

    #[test]
    fn raw_reference_policy_requires_explicit_linux_mihomo_declaration() {
        let mut value = manifest(true);
        value["referenceMeasurementPolicy"] = json!(RAW_REFERENCE_POLICY);
        assert!(Config::parse(&value).is_err());
        value["mode"] = json!("off");
        value["referenceClient"] = json!("mihomo");
        value["referenceForProcessingMode"] = json!("js");
        value["path"] = json!("linux-real-tun");
        value["fixtureClientIPv4"] = json!("198.18.0.2");
        value["originCASHA256"] = json!("a".repeat(64));
        assert_eq!(
            Config::parse(&value).is_ok(),
            cfg!(feature = "linux-reference")
        );
        value["referenceMeasurementPolicy"] = Value::Null;
        assert!(Config::parse(&value).is_err());
        value["referenceMeasurementPolicy"] = json!("unknown");
        assert!(Config::parse(&value).is_err());
    }

    #[test]
    fn linux_vole_uses_the_strict_workload_and_rejects_raw_reference_fields() {
        let mut value = manifest(true);
        value["path"] = json!(LINUX_TUN_PATH);
        assert!(Config::parse(&value).is_err());
        value["executionDriver"] = json!("linux-vole");
        if linux_vole_manifest(&value) {
            let config = Config::parse(&value).unwrap();
            assert!(!config.reference && !config.raw_reference);
            assert_eq!(config.mode, "js");
            value["path"] = json!(OPENWRT_TUN_PATH);
            assert!(!Config::parse(&value).unwrap().reference);
        } else {
            assert!(Config::parse(&value).is_err());
        }
        for key in ["referenceClient", "referenceMeasurementPolicy"] {
            let mut invalid = value.clone();
            invalid[key] = Value::Null;
            assert!(Config::parse(&invalid).is_err());
        }
        value["mode"] = json!("off");
        assert!(Config::parse(&value).is_err());
    }
    fn manifest(udp: bool) -> Value {
        let mut targets = Vec::new();
        let mut flows = Vec::new();
        for family in ["http-plain", "https-h1", "https-h2"] {
            for (branch, ip) in [("hit", "10.23.1.2"), ("miss", "10.23.2.2")] {
                targets.push(
                    json!({"host":format!("{branch}.load.test"),"port":24000+targets.len(),
                    "family":family,"cnBranch":branch,"ipv4":ip,"originLeafSHA256":"a".repeat(64),
                    "expectedSourceSHA256":"b".repeat(64)}),
                );
            }
            let count = if udp {
                4
            } else if family == "http-plain" {
                6
            } else {
                5
            };
            for direction in ["up", "down"] {
                for branch in ["hit", "miss"] {
                    for _ in 0..count {
                        flows.push(json!({"flow":flows.len(),"family":family,"cnBranch":branch,"direction":direction,
                    "targetIndex":targets.len()-2+usize::from(branch=="miss"),"associationDestinations":1}));
                    }
                }
            }
        }
        if udp {
            for direction in ["up", "down"] {
                for branch in ["hit", "miss"] {
                    for _ in 0..4 {
                        flows.push(json!({"flow":flows.len(),"family":"udp","cnBranch":branch,"direction":direction,
                "targetIndex":Value::Null,"associationDestinations":64}));
                    }
                }
            }
        }
        json!({"windowID":"offline-test","token":"c".repeat(64),"mode":"js","offeredMbps":1000,
            "workloadVersion":WORKLOAD_VERSION,"path":if cfg!(windows) { WINDOWS_TUN_PATH } else { MAC_TUN_PATH },"fixtureClientIPv4":"198.18.0.2",
            "udpSourceBasePort":if cfg!(windows) { full_udp::WINDOWS_SOURCE_BASE } else { full_udp::LEGACY_SOURCE_BASE },
            "bodyBytes":65536,"seconds":60,"drainSeconds":10,"udpBasePort":25000,
            "caFile":"unused-during-parse.pem","mitmCASHA256":"d".repeat(64),
            "generatorTimerBackend":"ordinary","generatorTimerScheduling":"qos","generatorThreadPolicy":"inherit",
            "targets":targets,"fullFlows":flows,"origins":[
                {"cnBranch":"hit","ipv4":"10.23.1.2","expectedSourceIPv4":"10.23.0.2","controlAddress":"10.23.1.2:28200","controlToken":"e".repeat(64)},
                {"cnBranch":"miss","ipv4":"10.23.2.2","expectedSourceIPv4":"10.23.0.3","controlAddress":"10.23.2.2:28200","controlToken":"f".repeat(64)}]})
    }
    #[test]
    fn shared_host_keeps_branch_udp_ranges_separate() {
        let mut value = manifest(true);
        value["originPortsByBranch"] = json!({"hit": {}, "miss": {}});
        value["origins"][0]["udpBasePort"] = json!(25000);
        value["origins"][1]["udpBasePort"] = json!(25100);
        value["origins"][1]["ipv4"] = json!("10.23.1.2");
        value["origins"][1]["controlAddress"] = json!("10.23.1.2:28201");
        for row in value["targets"].as_array_mut().unwrap() {
            row["ipv4"] = json!("10.23.1.2");
        }
        let flows = Config::parse(&value).unwrap().udp_flows();
        assert_eq!(flows[0].base_port, 25000);
        assert_eq!(flows[4].base_port, 25100);
        value["origins"][1]["udpBasePort"] = json!(25063);
        assert!(Config::parse(&value).is_err());
    }

    #[test]
    fn exact_full_profile_parsing_preserves_tcp_only_and_all_udp_destinations() {
        for udp in [false, true] {
            let config = Config::parse(&manifest(udp)).unwrap();
            assert_eq!(config.udp, udp);
            assert_eq!(config.flows.len(), 64);
            assert_eq!(config.udp_flows().len(), if udp { 16 } else { 0 });
            assert_eq!(
                config.origins[0].expected_source_ipv4,
                Ipv4Addr::new(10, 23, 0, 2)
            );
            assert_eq!(
                config.origins[1].expected_source_ipv4,
                Ipv4Addr::new(10, 23, 0, 3)
            );
        }
        let mut changed = manifest(true);
        changed["fullFlows"][48]["associationDestinations"] = json!(1);
        assert_eq!(
            Config::parse(&changed).unwrap().udp_flows()[0].destinations,
            1
        );
        changed["origins"][0]["controlAddress"] = json!("203.0.113.23:28200");
        assert!(Config::parse(&changed).is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn slow_serial_cells_keep_their_own_deadlines() {
        let stop = CancellationToken::new();
        let start = Instant::now();
        let admission = Arc::new(Admission {
            ready: false.into(),
            terminal: false.into(),
        });
        for _ in 0..FINITE_HTTP_CELLS {
            admission.ready.store(false, Ordering::Release);
            let producer = admission.clone();
            let owner = tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(80)).await;
                producer.ready.store(true, Ordering::Release);
            });
            let (_, error) = wait_finite_http(
                &admission,
                Instant::now() + FINITE_CELL_TIMEOUT,
                &stop,
                true,
            )
            .await;
            assert_eq!(error, None);
            owner.await.unwrap();
        }
        assert!(Instant::now() - start > FINITE_LATENCY_WARNING);
        admission.ready.store(false, Ordering::Release);
        let deadline = Instant::now() + FINITE_CELL_TIMEOUT;
        let (finished, error) = wait_finite_http(&admission, deadline, &stop, true).await;
        assert!(finished >= deadline);
        assert_eq!(error, Some("finite HTTP deadline expired"));
        stop.cancel();
        let (_, error) = wait_finite_http(
            &admission,
            Instant::now() + FINITE_CELL_TIMEOUT,
            &stop,
            true,
        )
        .await;
        assert_eq!(error, Some("finite HTTP owner cancelled"));
    }

    #[cfg(windows)]
    #[test]
    fn windows_udp_sources_require_the_frozen_unreserved_lane_base() {
        let mut inputs = manifest(true);
        let lanes = Config::parse(&inputs).unwrap().udp_flows();
        assert_eq!(lanes[0].source(), "198.18.0.2:37048".parse().unwrap());
        assert_eq!(lanes[15].source(), "198.18.0.2:37063".parse().unwrap());
        inputs["udpSourceBasePort"] = json!(full_udp::LEGACY_SOURCE_BASE);
        assert!(Config::parse(&inputs).is_err());
        inputs.as_object_mut().unwrap().remove("udpSourceBasePort");
        assert!(Config::parse(&inputs).is_err());
    }
    #[test]
    fn udp_source_expectation_is_an_explicit_numeric_ipv4() {
        for invalid in [Value::Null, json!(""), json!("::1"), json!("not-an-ip")] {
            let mut changed = manifest(true);
            changed["origins"][0]["expectedSourceIPv4"] = invalid;
            assert!(Config::parse(&changed).is_err());
        }
    }

    #[test]
    fn altered_rate_flow_strata_or_unguarded_off_mode_cannot_be_formal() {
        for (key, value) in [
            ("offeredMbps", json!(900)),
            ("bodyBytes", json!(4096)),
            ("seconds", json!(59)),
            ("mode", json!("off")),
        ] {
            let mut changed = manifest(true);
            changed[key] = value;
            assert!(Config::parse(&changed).is_err());
        }
        let mut changed = manifest(true);
        changed["fullFlows"][0]["direction"] = json!("down");
        assert!(Config::parse(&changed).is_err());
        let mut changed = manifest(true);
        changed["preflightOnly"] = json!(true);
        assert!(Config::parse(&changed).is_err());
        changed["diagnostic"] = json!(true);
        assert!(Config::parse(&changed).is_ok());
    }
}
