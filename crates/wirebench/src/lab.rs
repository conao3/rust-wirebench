//! Declarative multi-node Linux 7.x network test lab (`LabBuilder`, `Lab`, `Node`).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::File;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use unkernel_rs::{
    ExecOptions, ExecResult, NetConfig, NetDeviceFactory, RestoreOptions, Vm, VmConfig,
};

use crate::binary::GuestBinary;
use crate::fabric::{Cable, Direction, EndpointKind, Fabric, SubnetIp};
use crate::nat::NatTable;
use crate::packet::format_mac;
use crate::process::{GuestProcess, SpawnOptions};
use crate::snapshot::{
    SNAPSHOT_BASE_MAC, SnapshotAcquireInfo, SnapshotKey, SnapshotOrigin, acquire_base_snapshot,
    make_base_vm_config,
};

/// Hard lifetime of a lab VM, counted from its boot or restore.
///
/// `unkernel-rs` kills a VM at this age, so it must outlast any realistic test. It has to be set
/// explicitly: a restored VM otherwise inherits the short limit of the VM that built the base
/// snapshot. The same value bounds the wait for guest readiness during boot.
const LAB_VM_LIFETIME: Duration = Duration::from_secs(24 * 60 * 60);

/// Detailed startup timing breakdown for benchmarking and diagnostics.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct LabTimings {
    pub used_snapshot: bool,
    pub snapshot_origin: Option<SnapshotOrigin>,
    pub snapshot_acquire_ms: u64,
    pub vm_boot_or_restore_ms: u64,
    pub guest_net_config_ms: u64,
    pub total_ms: u64,
    pub node_count: usize,
    pub cable_count: usize,
    /// Full base snapshot acquisition report, including cache save and discard diagnostics.
    pub snapshot: Option<SnapshotAcquireInfo>,
}

#[derive(Debug, Clone)]
struct NodeSpec {
    name: String,
    ips: Vec<SubnetIp>,
    gateway: Option<Ipv4Addr>,
    routes: Vec<(SubnetIp, Ipv4Addr)>,
    mtu: Option<u32>,
    ip_forward: bool,
    mac: Option<[u8; 6]>,
    extra_hosts: Vec<(Ipv4Addr, String)>,
    /// Input errors recorded by [`NodeBuilder`] and reported by [`LabBuilder::validate`].
    errors: Vec<String>,
}

/// Fluent builder for configuring an individual Linux 7.x node inside [`LabBuilder`].
///
/// Setters never panic: malformed input is recorded on the node and reported by
/// [`LabBuilder::validate`] (and therefore by [`LabBuilder::build`]) together with every other
/// configuration problem.
pub struct NodeBuilder {
    spec: NodeSpec,
}

impl NodeBuilder {
    fn new(name: impl Into<String>) -> Self {
        Self {
            spec: NodeSpec {
                name: name.into(),
                ips: Vec::new(),
                gateway: None,
                routes: Vec::new(),
                mtu: None,
                ip_forward: false,
                mac: None,
                extra_hosts: Vec::new(),
                errors: Vec::new(),
            },
        }
    }

    /// Add an IPv4 CIDR address (e.g. `"10.0.0.1/24"`) to this node's `eth0`.
    /// Multiple calls assign multiple subnet addresses (useful for multi-homed routers).
    pub fn ip(mut self, cidr: &str) -> Self {
        match parse_cidr(cidr) {
            Ok(parsed) => self.spec.ips.push(parsed),
            Err(e) => self
                .spec
                .errors
                .push(format!("invalid CIDR {cidr:?}: {e:#}")),
        }
        self
    }

    /// Set the default IPv4 gateway (`ip route replace default via <gw>`).
    pub fn gateway(mut self, gw: &str) -> Self {
        match gw.parse::<Ipv4Addr>() {
            Ok(ip) => self.spec.gateway = Some(ip),
            Err(e) => self
                .spec
                .errors
                .push(format!("invalid gateway IP {gw:?}: {e}")),
        }
        self
    }

    /// Add a static IPv4 route (e.g. `.route("10.20.0.0/24", "10.10.0.1")`).
    /// The destination must be an IPv4 CIDR; use [`Self::gateway`] for the default route.
    pub fn route(mut self, dest_cidr: &str, via: &str) -> Self {
        let dest = parse_cidr(dest_cidr)
            .map_err(|e| format!("invalid route destination {dest_cidr:?}: {e:#}"));
        let via_ip = via
            .parse::<Ipv4Addr>()
            .map_err(|e| format!("invalid route next-hop {via:?}: {e}"));
        match (dest, via_ip) {
            (Ok(dest), Ok(via_ip)) => self.spec.routes.push((dest, via_ip)),
            (dest, via_ip) => self
                .spec
                .errors
                .extend(dest.err().into_iter().chain(via_ip.err())),
        }
        self
    }

    /// Configure `eth0` link MTU inside the guest Linux kernel (default: 1500).
    ///
    /// [`LabBuilder::validate`] accepts `68..=65535` (the Linux IPv4 minimum up to the largest
    /// Ethernet frame the fabric carries).
    pub fn mtu(mut self, mtu: u32) -> Self {
        self.spec.mtu = Some(mtu);
        self
    }

    /// Enable or disable Linux IPv4 forwarding (`net.ipv4.ip_forward=1` + `send_redirects=0`).
    pub fn ip_forward(mut self, enabled: bool) -> Self {
        self.spec.ip_forward = enabled;
        self
    }

    /// Override the deterministic MAC address assigned to this node.
    pub fn mac(mut self, mac: [u8; 6]) -> Self {
        self.spec.mac = Some(mac);
        self
    }

    /// Add an extra `/etc/hosts` mapping on this node.
    pub fn host_entry(mut self, ip: &str, hostname: impl Into<String>) -> Self {
        match ip.parse::<Ipv4Addr>() {
            Ok(parsed) => self.spec.extra_hosts.push((parsed, hostname.into())),
            Err(e) => self
                .spec
                .errors
                .push(format!("invalid host IP {ip:?}: {e}")),
        }
        self
    }
}

/// Declarative builder for constructing a multi-node Linux 7.x virtual network lab.
pub struct LabBuilder {
    seed: u64,
    distro: String,
    memory_mib: u32,
    cpus: u32,
    snapshot_cache: bool,
    rebuild_snapshot: bool,
    offline: bool,
    cache_dir: Option<PathBuf>,
    pcap_path: Option<PathBuf>,
    nodes: Vec<NodeSpec>,
    switches: Vec<String>,
    cables: Vec<(String, String, String)>,
}

impl Default for LabBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl LabBuilder {
    pub fn new() -> Self {
        Self {
            seed: 0x5749_5245_4245_0001,
            distro: "alpine".to_string(),
            memory_mib: 128,
            cpus: 1,
            snapshot_cache: true,
            rebuild_snapshot: false,
            offline: false,
            cache_dir: None,
            pcap_path: None,
            nodes: Vec::new(),
            switches: Vec::new(),
            cables: Vec::new(),
        }
    }

    /// Deterministic PRNG seed used by all cables' drop/jitter/duplication simulators.
    pub fn seed(mut self, seed: u64) -> Self {
        self.seed = seed;
        self
    }

    /// Guest distro rootfs (`"alpine"` by default).
    pub fn distro(mut self, distro: impl Into<String>) -> Self {
        self.distro = distro.into();
        self
    }

    /// Guest RAM in MiB per node (default: 128).
    pub fn memory_mib(mut self, mib: u32) -> Self {
        self.memory_mib = mib;
        self
    }

    /// vCPU count per node (default: 1).
    pub fn cpus(mut self, cpus: u32) -> Self {
        self.cpus = cpus;
        self
    }

    /// Enable or disable live-RAM `.ukram` base snapshot caching (default: `true`).
    pub fn snapshot_cache(mut self, enabled: bool) -> Self {
        self.snapshot_cache = enabled;
        self
    }

    /// Force rebuilding the cached base `.ukram` snapshot on disk.
    pub fn rebuild_snapshot(mut self, rebuild: bool) -> Self {
        self.rebuild_snapshot = rebuild;
        self
    }

    /// Stay strictly offline (require pre-fetched `unkernel-rs` artifacts in cache).
    pub fn offline(mut self, offline: bool) -> Self {
        self.offline = offline;
        self
    }

    /// Override `unkernel-rs` artifact and snapshot cache directory.
    pub fn cache_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.cache_dir = Some(dir.into());
        self
    }

    /// Record every L2 Ethernet frame traversing the lab to a Wireshark-compatible PCAPng file.
    pub fn pcap(mut self, path: impl Into<PathBuf>) -> Self {
        self.pcap_path = Some(path.into());
        self
    }

    /// Add a real Linux 7.x VM node to the topology.
    pub fn node(
        mut self,
        name: impl Into<String>,
        configure: impl FnOnce(NodeBuilder) -> NodeBuilder,
    ) -> Self {
        let nb = configure(NodeBuilder::new(name));
        self.nodes.push(nb.spec);
        self
    }

    /// Add a real Linux 7.x L3 router node (`net.ipv4.ip_forward=1`, `send_redirects=0`).
    pub fn router(
        mut self,
        name: impl Into<String>,
        configure: impl FnOnce(NodeBuilder) -> NodeBuilder,
    ) -> Self {
        let nb = configure(NodeBuilder::new(name).ip_forward(true));
        self.nodes.push(nb.spec);
        self
    }

    /// Add a zero-VM virtual L2 learning switch inside the fabric (connect 3+ nodes with
    /// independent per-leg cables).
    pub fn switch(mut self, name: impl Into<String>) -> Self {
        self.switches.push(name.into());
        self
    }

    /// Connect two endpoints (nodes or switches) with a named virtual L2 cable.
    pub fn cable(
        mut self,
        name: impl Into<String>,
        endpoint_a: impl Into<String>,
        endpoint_b: impl Into<String>,
    ) -> Self {
        self.cables
            .push((name.into(), endpoint_a.into(), endpoint_b.into()));
        self
    }

    /// Check the lab configuration without booting VMs, preloading artifacts, or
    /// creating a packet capture. Guest kernel configuration is checked by [`Self::build`].
    ///
    /// Every problem is collected before returning, so one call reports all of them: malformed
    /// [`NodeBuilder`] input, VM resources, endpoint and cable names, link references, node MAC
    /// and IPv4 address collisions, MTU range, and cabling loops between virtual switches.
    pub fn validate(&self) -> Result<()> {
        let mut problems: Vec<String> = Vec::new();
        if self.nodes.is_empty() {
            problems.push("LabBuilder requires at least one node".to_string());
        }
        if self.memory_mib == 0 || self.cpus == 0 {
            problems.push("LabBuilder requires nonzero guest memory and CPU count".to_string());
        }
        if self.nodes.len() > MAX_NODES {
            problems.push(format!("LabBuilder supports at most {MAX_NODES} nodes"));
        }

        let mut endpoints = HashSet::new();
        let mut mac_owners = HashMap::new();
        let mut ip_owners: HashMap<Ipv4Addr, &str> = HashMap::new();
        for (idx, spec) in self.nodes.iter().enumerate() {
            problems.extend(
                spec.errors
                    .iter()
                    .map(|error| format!("node {:?}: {error}", spec.name)),
            );
            problems.extend(validate_hostname_token("node name", &spec.name).err());
            for (_, hostname) in &spec.extra_hosts {
                problems.extend(validate_hostname_token("extra_hosts hostname", hostname).err());
            }
            if !endpoints.insert(spec.name.as_str()) {
                problems.push(format!("duplicate endpoint name {:?}", spec.name));
            }
            let mac = spec.mac.unwrap_or_else(|| allocate_mac(idx));
            if mac == [0; 6] || (mac[0] & 1) != 0 {
                problems.push(format!(
                    "node {:?} requires a nonzero unicast MAC, got {}",
                    spec.name,
                    format_mac(mac)
                ));
            } else if let Some(previous) = mac_owners.insert(mac, spec.name.as_str()) {
                problems.push(format!(
                    "nodes {previous:?} and {:?} share MAC {}",
                    spec.name,
                    format_mac(mac)
                ));
            }
            for subnet in &spec.ips {
                match ip_owners.insert(subnet.ip, spec.name.as_str()) {
                    Some(previous) if previous == spec.name => problems.push(format!(
                        "node {:?} assigns IPv4 address {} more than once",
                        spec.name, subnet.ip
                    )),
                    Some(previous) => problems.push(format!(
                        "nodes {previous:?} and {:?} share IPv4 address {}",
                        spec.name, subnet.ip
                    )),
                    None => {}
                }
            }
            if let Some(mtu) = spec.mtu
                && !(MIN_NODE_MTU..=MAX_NODE_MTU).contains(&mtu)
            {
                problems.push(format!(
                    "node {:?} MTU {mtu} is outside {MIN_NODE_MTU}..={MAX_NODE_MTU}",
                    spec.name
                ));
            }
        }
        let mut switch_ids: HashMap<&str, usize> = HashMap::new();
        for name in &self.switches {
            if !endpoints.insert(name) {
                problems.push(format!("duplicate endpoint name {name:?}"));
            }
            let next_id = switch_ids.len();
            switch_ids.entry(name.as_str()).or_insert(next_id);
        }

        // Virtual switches run no spanning tree, so a cycle of switch-to-switch cables (two
        // parallel cables included) would multiply every flooded frame until the hop limit.
        let mut switch_groups: Vec<usize> = (0..switch_ids.len()).collect();
        let mut cable_names = HashSet::new();
        for (name, a, b) in &self.cables {
            if !cable_names.insert(name) {
                problems.push(format!("duplicate cable name {name:?}"));
            }
            for endpoint in [a, b] {
                if !endpoints.contains(endpoint.as_str()) {
                    problems.push(format!(
                        "cable {name:?} references unknown endpoint {endpoint:?}"
                    ));
                }
            }
            if a == b {
                problems.push(format!(
                    "cable {name:?} cannot connect endpoint {a:?} to itself"
                ));
            } else if let (Some(&id_a), Some(&id_b)) =
                (switch_ids.get(a.as_str()), switch_ids.get(b.as_str()))
            {
                let root_a = find_group(&mut switch_groups, id_a);
                let root_b = find_group(&mut switch_groups, id_b);
                if root_a == root_b {
                    problems.push(format!(
                        "cable {name:?} closes a loop between virtual switches {a:?} and {b:?}"
                    ));
                } else {
                    switch_groups[root_a] = root_b;
                }
            }
        }

        match problems.len() {
            0 => Ok(()),
            1 => Err(anyhow!("{}", problems[0])),
            count => Err(anyhow!(
                "invalid lab configuration ({count} problems):\n  - {}",
                problems.join("\n  - ")
            )),
        }
    }

    /// Boot (or restore from snapshot) all nodes in parallel, configure guest Linux networking,
    /// and return a live [`Lab`].
    pub fn build(self) -> Result<Lab> {
        let t_total = Instant::now();
        self.validate()?;

        let mut endpoint_ids: HashMap<String, usize> = HashMap::new();
        let fabric = Fabric::new(self.seed);
        if let Some(pcap_path) = &self.pcap_path {
            if let Some(parent) = pcap_path.parent()
                && !parent.as_os_str().is_empty()
            {
                std::fs::create_dir_all(parent)?;
            }
            let file = File::create(pcap_path)
                .with_context(|| format!("create pcapng file {}", pcap_path.display()))?;
            fabric.attach_pcap(file)?;
        }

        let mut node_ep_info: Vec<(NodeSpec, usize, [u8; 6])> =
            Vec::with_capacity(self.nodes.len());
        for (idx, spec) in self.nodes.into_iter().enumerate() {
            let mac = spec.mac.unwrap_or_else(|| allocate_mac(idx));
            let ep_id =
                fabric.add_endpoint(spec.name.clone(), EndpointKind::Vm, mac, spec.ips.clone());
            endpoint_ids.insert(spec.name.clone(), ep_id);
            node_ep_info.push((spec, ep_id, mac));
        }

        for sw_name in self.switches {
            let ep_id =
                fabric.add_endpoint(sw_name.clone(), EndpointKind::Switch, [0; 6], Vec::new());
            endpoint_ids.insert(sw_name, ep_id);
        }

        let mut cables_map: BTreeMap<String, Cable> = BTreeMap::new();
        for (cname, ep_a, ep_b) in self.cables {
            let id_a = endpoint_ids[&ep_a];
            let id_b = endpoint_ids[&ep_b];
            let cable = fabric.add_cable(cname.clone(), id_a, id_b);
            cables_map.insert(cname, cable);
        }

        // Build shared `/etc/hosts` block for all VM nodes (using each node's first IP)
        let mut shared_hosts = String::from("127.0.0.1 localhost\n");
        for (spec, _, _) in &node_ep_info {
            if let Some(first_ip) = spec.ips.first() {
                shared_hosts.push_str(&format!("{} {}\n", first_ip.ip, spec.name));
            }
        }

        // Acquire base RamSnapshot OR preload artifacts for cold boot
        let mut snap_info: Option<SnapshotAcquireInfo> = None;
        let base_snapshot = if self.snapshot_cache {
            let (snap, info) = acquire_base_snapshot(
                &self.distro,
                self.memory_mib,
                self.cpus,
                self.cache_dir.as_deref(),
                self.offline,
                self.rebuild_snapshot,
            )?;
            snap_info = Some(info);
            Some(snap)
        } else {
            let key = SnapshotKey {
                distro: self.distro.clone(),
                memory_mib: self.memory_mib,
                cpus: self.cpus,
                unkernel_version: unkernel_rs::DEFAULT_UNKERNEL_VERSION.to_string(),
                cache_dir: self.cache_dir.clone(),
            };
            let preload_cfg = make_base_vm_config(&key, self.offline);
            Vm::preload(&preload_cfg).map_err(|e| anyhow!("preload unkernel artifacts: {e}"))?;
            None
        };

        // Boot or restore all VM nodes in parallel
        let t_boot = Instant::now();
        let mut boot_handles = Vec::with_capacity(node_ep_info.len());
        let mut boot_error = None;
        for (spec, ep_id, mac) in node_ep_info {
            let fab = Arc::clone(&fabric);
            let snap_opt = base_snapshot.clone();
            let distro = self.distro.clone();
            let memory_mib = self.memory_mib;
            let cpus = self.cpus;
            let cache_dir = self.cache_dir.clone();
            let hosts_base = shared_hosts.clone();

            let name = spec.name.clone();
            let handle = std::thread::Builder::new().spawn(move || -> Result<(Node, u64)> {
                let wire_mac_initial = if snap_opt.is_some() {
                    SNAPSHOT_BASE_MAC
                } else {
                    mac
                };
                let fab_factory = Arc::clone(&fab);
                let factory = NetDeviceFactory::new(move |raise_irq| {
                    Ok(fab_factory.attach_vm_port(ep_id, wire_mac_initial, raise_irq))
                });

                let vm = if let Some(snap) = snap_opt {
                    snap.restore_with_options(
                        RestoreOptions::new()
                            .net(NetConfig::default())
                            .net_device(factory)
                            .vm_timeout(LAB_VM_LIFETIME),
                    )
                    .map_err(|e| anyhow!("[{}] restore RAM snapshot failed: {e}", spec.name))?
                } else {
                    let mut cfg = VmConfig {
                        memory_mib,
                        cpus,
                        distro: Some(distro),
                        cache_dir,
                        offline: true,
                        net_device: Some(factory),
                        vm_timeout: Some(LAB_VM_LIFETIME),
                        ..VmConfig::default()
                    };
                    cfg.net.enabled = false;
                    Vm::boot(cfg).map_err(|e| anyhow!("[{}] cold boot failed: {e}", spec.name))?
                };

                let t_net = Instant::now();
                if let Err(err) = configure_guest_network(&vm, &fab, ep_id, &spec, mac, &hosts_base)
                {
                    vm.shutdown();
                    return Err(err);
                }
                let net_ms = t_net.elapsed().as_millis() as u64;

                let ips: Vec<Ipv4Addr> = spec.ips.iter().map(|s| s.ip).collect();
                let node = Node {
                    name: spec.name.clone(),
                    vm,
                    ips,
                    mac,
                    mounted_dirs: Mutex::new(HashMap::new()),
                    next_mount_idx: Mutex::new(0),
                };
                Ok((node, net_ms))
            });
            match handle {
                Ok(handle) => boot_handles.push((name, handle)),
                Err(error) => {
                    boot_error = Some(anyhow!("[{name}] start node boot thread: {error}"));
                    break;
                }
            }
        }

        let mut nodes_map: BTreeMap<String, Node> = BTreeMap::new();
        let mut max_net_ms = 0u64;
        // Always join every started worker, so a failed build cannot leave peers booting
        // or configuring VMs after the caller has received the error.
        for (name, handle) in boot_handles {
            let result = handle
                .join()
                .map_err(|_| anyhow!("[{name}] node boot thread panicked"))
                .and_then(|result| result);
            match result {
                Ok((node, net_ms)) => {
                    max_net_ms = max_net_ms.max(net_ms);
                    nodes_map.insert(name, node);
                }
                Err(error) => {
                    boot_error.get_or_insert(error);
                }
            }
        }
        if let Some(error) = boot_error {
            fabric.shutdown();
            for node in nodes_map.values() {
                node.vm.shutdown();
            }
            return Err(error);
        }

        let boot_plus_net_ms = t_boot.elapsed().as_millis() as u64;
        let timings = LabTimings {
            used_snapshot: self.snapshot_cache,
            snapshot_origin: snap_info.as_ref().map(|i| i.origin),
            snapshot_acquire_ms: snap_info.as_ref().map(|i| i.elapsed_ms).unwrap_or(0),
            vm_boot_or_restore_ms: boot_plus_net_ms.saturating_sub(max_net_ms),
            guest_net_config_ms: max_net_ms,
            total_ms: t_total.elapsed().as_millis() as u64,
            node_count: nodes_map.len(),
            cable_count: cables_map.len(),
            snapshot: snap_info,
        };

        Ok(Lab {
            fabric,
            nodes: nodes_map,
            cables: cables_map,
            timings,
        })
    }
}

fn configure_guest_network(
    vm: &Vm,
    fabric: &Fabric,
    ep_id: usize,
    spec: &NodeSpec,
    mac: [u8; 6],
    hosts_base: &str,
) -> Result<()> {
    let mut hosts = hosts_base.to_string();
    for (ip, name) in &spec.extra_hosts {
        hosts.push_str(&format!("{ip} {name}\n"));
    }

    let mac_str = format_mac(mac);
    let mut script = String::from("set -e\n");
    script.push_str(&format!(
        "hostname {} 2>/dev/null || true\n",
        shell_quote(&spec.name),
    ));
    script.push_str("ip link set lo up 2>/dev/null || true\n");
    script.push_str("ip link set dev eth0 down 2>/dev/null || true\n");
    script.push_str(&format!(
        "if ip link set dev eth0 address {mac_str} 2>/dev/null; then echo WIREBENCH_MAC_OK; else echo WIREBENCH_MAC_FALLBACK; fi\n"
    ));
    if let Some(mtu) = spec.mtu {
        script.push_str(&format!("ip link set dev eth0 mtu {mtu}\n"));
    }
    script.push_str("ip addr flush dev eth0 2>/dev/null || true\n");
    for s in &spec.ips {
        script.push_str(&format!("ip addr add {}/{} dev eth0\n", s.ip, s.prefix_len));
    }
    script.push_str("ip link set dev eth0 up\n");
    if let Some(gw) = spec.gateway {
        script.push_str(&format!("ip route replace default via {gw} dev eth0\n"));
    }
    for (dest, via) in &spec.routes {
        script.push_str(&format!(
            "ip route replace {}/{} via {via} dev eth0\n",
            dest.ip, dest.prefix_len,
        ));
    }
    if spec.ip_forward {
        script.push_str("sysctl -q -w net.ipv4.ip_forward=1\n");
        script.push_str("sysctl -q -w net.ipv4.conf.all.send_redirects=0 2>/dev/null || true\n");
        script.push_str("sysctl -q -w net.ipv4.conf.eth0.send_redirects=0 2>/dev/null || true\n");
    }
    script.push_str("mkdir -p /wirebench/mounts\n");
    script.push_str("cat > /etc/hosts\n");

    let mut opts = ExecOptions::shell(script);
    opts.user = Some("root".to_string());
    opts.stdin = Some(hosts.into_bytes());
    opts.timeout_ms = Some(15_000);
    let res = vm
        .exec(&opts)
        .map_err(|e| anyhow!("[{}] guest network setup failed: {e}", spec.name))?;
    if res.exit_code != Some(0) {
        bail!(
            "[{}] guest network setup exited {:?}: stdout={} stderr={}",
            spec.name,
            res.exit_code,
            res.stdout_lossy(),
            res.stderr_lossy()
        );
    }

    if res.stdout_lossy().contains("WIREBENCH_MAC_OK") {
        // Guest kernel accepted the logical MAC directly: zero MAC rewriting needed!
        fabric.set_endpoint_wire_mac(ep_id, mac);
    }
    Ok(())
}

/// Live multi-node Linux 7.x network test laboratory.
///
/// Automatically shuts down all guest VMs and flushes any PCAPng capture when dropped.
pub struct Lab {
    fabric: Arc<Fabric>,
    nodes: BTreeMap<String, Node>,
    cables: BTreeMap<String, Cable>,
    timings: LabTimings,
}

impl Lab {
    pub fn builder() -> LabBuilder {
        LabBuilder::new()
    }

    /// Retrieve a node by name (panics with available names if not found - ergonomic for tests).
    pub fn node(&self, name: &str) -> &Node {
        self.nodes.get(name).unwrap_or_else(|| {
            let names: Vec<&str> = self.nodes.keys().map(String::as_str).collect();
            panic!("unknown node {name:?} (available: {names:?})")
        })
    }

    pub fn try_node(&self, name: &str) -> Option<&Node> {
        self.nodes.get(name)
    }

    /// Retrieve a live [`Cable`] handle by name (panics with available names if not found).
    pub fn cable(&self, name: &str) -> Cable {
        self.cables.get(name).cloned().unwrap_or_else(|| {
            let names: Vec<&str> = self.cables.keys().map(String::as_str).collect();
            panic!("unknown cable {name:?} (available: {names:?})")
        })
    }

    pub fn try_cable(&self, name: &str) -> Option<Cable> {
        self.cables.get(name).cloned()
    }

    /// Install a stateful SNAT / Conntrack table on a named cable.
    pub fn attach_nat(
        &self,
        cable_name: &str,
        wan_ip: &str,
        outbound_dir: Direction,
    ) -> Result<NatTable> {
        let ip: Ipv4Addr = wan_ip
            .parse()
            .with_context(|| format!("invalid NAT WAN IP {wan_ip:?}"))?;
        let cable = self
            .try_cable(cable_name)
            .ok_or_else(|| anyhow!("unknown cable {cable_name:?}"))?;
        Ok(NatTable::attach(&cable, ip, outbound_dir))
    }

    /// Access the underlying L2 [`Fabric`].
    pub fn fabric(&self) -> &Arc<Fabric> {
        &self.fabric
    }

    /// Startup timing breakdown measured when this lab was constructed.
    pub fn timings(&self) -> &LabTimings {
        &self.timings
    }

    /// Flush any attached PCAPng capture file.
    ///
    /// Returns the first write or flush error the capture has hit; a lab without a capture
    /// always returns `Ok(())`.
    pub fn flush_pcap(&self) -> Result<()> {
        self.fabric.flush_pcap().context("flush PCAPng capture")
    }

    /// Gracefully shut down all guest VMs and fabric background threads.
    pub fn shutdown(&self) {
        self.fabric.shutdown();
        for node in self.nodes.values() {
            node.vm.shutdown();
        }
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Handle to one live Linux 7.x guest node inside a [`Lab`].
pub struct Node {
    name: String,
    vm: Vm,
    ips: Vec<Ipv4Addr>,
    mac: [u8; 6],
    mounted_dirs: Mutex<HashMap<PathBuf, String>>,
    next_mount_idx: Mutex<usize>,
}

impl Node {
    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn ips(&self) -> &[Ipv4Addr] {
        &self.ips
    }

    pub fn ip(&self) -> Option<Ipv4Addr> {
        self.ips.first().copied()
    }

    pub fn mac(&self) -> [u8; 6] {
        self.mac
    }

    /// Access the underlying `unkernel_rs::Vm` directly for advanced operations (VMI, mounts, etc.).
    pub fn vm(&self) -> &Vm {
        &self.vm
    }

    /// Run a shell command synchronously as `root` inside this guest Linux VM.
    pub fn exec(&self, shell_cmd: &str) -> Result<ExecResult> {
        let mut opts = ExecOptions::shell(shell_cmd);
        opts.user = Some("root".to_string());
        opts.timeout_ms = Some(30_000);
        self.exec_options(&opts)
    }

    /// Run a command with full [`ExecOptions`] control.
    pub fn exec_options(&self, opts: &ExecOptions) -> Result<ExecResult> {
        self.vm
            .exec(opts)
            .map_err(|e| anyhow!("[{}] exec failed: {e}", self.name))
    }

    /// Spawn a streaming background shell command inside this guest Linux VM.
    pub fn spawn_shell(&self, shell_cmd: &str) -> Result<GuestProcess> {
        let opts = SpawnOptions::shell(shell_cmd);
        GuestProcess::spawn(&self.vm, &self.name, &opts)
    }

    /// Spawn a streaming background program with arguments inside this guest Linux VM.
    pub fn spawn(
        &self,
        program: impl Into<String>,
        args: impl IntoIterator<Item = impl Into<String>>,
    ) -> Result<GuestProcess> {
        let opts = SpawnOptions::new(program, args);
        GuestProcess::spawn(&self.vm, &self.name, &opts)
    }

    /// Spawn with full [`SpawnOptions`] (custom env, cwd, user).
    pub fn spawn_options(&self, opts: &SpawnOptions) -> Result<GuestProcess> {
        GuestProcess::spawn(&self.vm, &self.name, opts)
    }

    /// Expose a compiled `aarch64-unknown-linux-musl` [`GuestBinary`] inside this guest via a
    /// zero-copy read-only 9P2000.L mount and return its executable guest path.
    pub fn install_binary(&self, bin: &GuestBinary) -> Result<String> {
        let parent = bin
            .host_path
            .parent()
            .ok_or_else(|| anyhow!("binary {} has no parent dir", bin.host_path.display()))?;
        let canon_parent = std::fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf());
        let file_name = bin
            .host_path
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| anyhow!("invalid binary filename {}", bin.host_path.display()))?;

        let mount_point = {
            let mut dirs = self.mounted_dirs.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = dirs.get(&canon_parent) {
                existing.clone()
            } else {
                let mut idx_guard = self
                    .next_mount_idx
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                let idx = *idx_guard;
                *idx_guard += 1;
                let guest_dir = format!("/wirebench/mounts/m{idx}");
                self.vm
                    .mount(&canon_parent, &guest_dir, true)
                    .map_err(|e| {
                        anyhow!(
                            "[{}] mount {} -> {} failed: {e}",
                            self.name,
                            canon_parent.display(),
                            guest_dir
                        )
                    })?;
                dirs.insert(canon_parent, guest_dir.clone());
                guest_dir
            }
        };

        Ok(format!("{mount_point}/{file_name}"))
    }

    /// Install (if needed) and spawn an unmodified `aarch64-unknown-linux-musl` [`GuestBinary`]
    /// as a live-streaming [`GuestProcess`].
    pub fn spawn_binary(
        &self,
        bin: &GuestBinary,
        args: impl IntoIterator<Item = impl Into<String>>,
    ) -> Result<GuestProcess> {
        let guest_path = self.install_binary(bin)?;
        self.spawn(guest_path, args)
    }

    /// Run a [`GuestBinary`] to completion synchronously and capture stdout/stderr/exit status.
    pub fn run_binary(
        &self,
        bin: &GuestBinary,
        args: impl IntoIterator<Item = impl Into<String>>,
    ) -> Result<ExecResult> {
        let guest_path = self.install_binary(bin)?;
        let mut opts = ExecOptions::new(guest_path, args);
        opts.user = Some("root".to_string());
        opts.timeout_ms = Some(30_000);
        self.exec_options(&opts)
    }

    /// Write raw bytes to a file inside the guest Linux filesystem (with octal mode, e.g. `0o755`).
    pub fn upload_file(&self, guest_path: &str, bytes: &[u8], mode: u32) -> Result<()> {
        if guest_path.is_empty() || guest_path.contains('\0') {
            bail!(
                "[{}] upload_file requires a non-empty guest path",
                self.name
            );
        }
        let parent = Path::new(guest_path)
            .parent()
            .and_then(|p| p.to_str())
            .unwrap_or("");
        let mode_octal = format!("{:o}", mode & 0o7777);
        let script = concat!(
            "set -e\n",
            "case \"$1\" in\n",
            "  \"\") ;;\n",
            "  -*) mkdir -p \"./$1\" ;;\n",
            "  *) mkdir -p \"$1\" ;;\n",
            "esac\n",
            "case \"$2\" in\n",
            "  -*) target=\"./$2\" ;;\n",
            "  *) target=\"$2\" ;;\n",
            "esac\n",
            "cat > \"$target\"\n",
            "chmod \"$3\" \"$target\"\n",
        );
        let mut opts = ExecOptions::new(
            "sh",
            [
                "-c",
                script,
                "wirebench-upload",
                parent,
                guest_path,
                &mode_octal,
            ],
        );
        opts.user = Some("root".to_string());
        opts.stdin = Some(bytes.to_vec());
        opts.timeout_ms = Some(15_000);
        let res = self.exec_options(&opts)?;
        if res.exit_code != Some(0) {
            bail!(
                "[{}] upload_file({guest_path}) failed: {}",
                self.name,
                res.stderr_lossy()
            );
        }
        Ok(())
    }

    /// Convenience helper to run BusyBox `ping` inside the guest Linux VM.
    pub fn ping(&self, target: &str, count: u32, timeout_secs: u32) -> Result<ExecResult> {
        if target.is_empty() || target.contains('\0') {
            bail!("[{}] ping requires a non-empty target", self.name);
        }
        let count_str = count.to_string();
        let timeout_str = timeout_secs.to_string();
        let mut opts =
            ExecOptions::new("ping", ["-c", &count_str, "-W", &timeout_str, "--", target]);
        opts.user = Some("root".to_string());
        let budget_ms = (count as u64)
            .saturating_mul((timeout_secs.max(1)) as u64)
            .saturating_mul(1_000)
            .saturating_add(5_000)
            .max(30_000);
        opts.timeout_ms = Some(budget_ms);
        self.exec_options(&opts)
    }
}

const MAX_NODES: usize = 0xff_ffff;
const MIN_NODE_MTU: u32 = 68;
const MAX_NODE_MTU: u32 = 65_535;

fn validate_hostname_token(kind: &str, value: &str) -> std::result::Result<(), String> {
    if value.is_empty() {
        return Err(format!("{kind} cannot be empty"));
    }
    if value.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(format!(
            "invalid {kind} {value:?}: must not contain whitespace or control characters"
        ));
    }
    Ok(())
}

/// Union-find root lookup with path halving.
fn find_group(groups: &mut [usize], mut id: usize) -> usize {
    while groups[id] != id {
        groups[id] = groups[groups[id]];
        id = groups[id];
    }
    id
}

fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

fn allocate_mac(index: usize) -> [u8; 6] {
    let id = (index as u64) + 1;
    let b3 = ((id >> 16) & 0xff) as u8;
    let b4 = ((id >> 8) & 0xff) as u8;
    let b5 = (id & 0xff) as u8;
    [0x52, 0x54, 0x10, b3, b4, b5]
}

fn parse_cidr(cidr: &str) -> Result<SubnetIp> {
    let (ip_str, prefix_str) = cidr
        .split_once('/')
        .ok_or_else(|| anyhow!("expected IPv4/prefix (e.g. 10.0.0.1/24), got {cidr:?}"))?;
    let ip: Ipv4Addr = ip_str
        .parse()
        .with_context(|| format!("invalid IPv4 address {ip_str:?}"))?;
    let prefix_len: u8 = prefix_str
        .parse()
        .with_context(|| format!("invalid prefix length {prefix_str:?}"))?;
    if prefix_len > 32 {
        bail!("prefix length {prefix_len} exceeds 32");
    }
    Ok(SubnetIp { ip, prefix_len })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_topology_without_touching_existing_capture() {
        let dir = tempfile::tempdir().unwrap();
        let capture = dir.path().join("lab.pcapng");
        std::fs::write(&capture, b"existing capture").unwrap();

        let builder = Lab::builder()
            .pcap(&capture)
            .node("client", |n| n.ip("192.0.2.2/24"))
            .cable("uplink", "client", "missing");
        let err = builder.validate().unwrap_err();
        assert!(err.to_string().contains("unknown endpoint \"missing\""));
        let build_error = builder.build().err().expect("invalid lab should not boot");
        assert_eq!(build_error.to_string(), err.to_string());
        assert_eq!(std::fs::read(capture).unwrap(), b"existing capture");
    }

    #[test]
    fn validates_routed_topology_with_switch() {
        Lab::builder()
            .node("client", |n| n.ip("192.0.2.2/24").gateway("192.0.2.1"))
            .router("router", |n| n.ip("192.0.2.1/24").ip("198.51.100.1/24"))
            .node("server", |n| n.ip("198.51.100.2/24"))
            .switch("lan")
            .cable("access", "client", "lan")
            .cable("uplink", "lan", "router")
            .cable("wan", "router", "server")
            .validate()
            .unwrap();
    }

    #[test]
    fn refuses_ambiguous_endpoint_and_cable_definitions() {
        let topology = || Lab::builder().node("client", |n| n).switch("lan");
        for (builder, expected) in [
            (Lab::builder(), "at least one node"),
            (topology().cpus(0), "nonzero guest memory and CPU count"),
            (topology().switch("client"), "duplicate endpoint name"),
            (topology().cable("loop", "lan", "lan"), "to itself"),
            (
                topology()
                    .cable("link", "client", "lan")
                    .cable("link", "lan", "client"),
                "duplicate cable name",
            ),
            (
                topology().node("server", |n| n.mac(allocate_mac(0))),
                "share MAC",
            ),
            (
                Lab::builder().node("client", |n| n.mac([0xff; 6])),
                "requires a nonzero unicast MAC",
            ),
            (Lab::builder().node("", |n| n), "node name cannot be empty"),
            (
                Lab::builder().node("bad name", |n| n),
                "must not contain whitespace or control characters",
            ),
            (
                Lab::builder().node("bad\nnode", |n| n),
                "must not contain whitespace or control characters",
            ),
            (
                Lab::builder().node("client", |n| {
                    n.host_entry("10.0.0.9", "api\n127.0.0.1 evil")
                }),
                "extra_hosts hostname",
            ),
            (
                Lab::builder().node("client", |n| n.host_entry("10.0.0.9", "")),
                "extra_hosts hostname cannot be empty",
            ),
        ] {
            let err = builder.validate().unwrap_err();
            assert!(err.to_string().contains(expected), "{err}");
        }
    }

    #[test]
    fn node_builder_input_errors_are_reported_together_by_validate() {
        let builder = Lab::builder()
            .node("client", |n| {
                n.ip("10.0.0.300/24")
                    .ip("10.0.0.2")
                    .gateway("not-an-ip")
                    .route("10.20.0.0/40", "10.0.0.1")
                    .route("10.30.0.0/24", "nowhere")
                    .host_entry("999.0.0.1", "api")
                    .mtu(67)
            })
            .node("server", |n| n.ip("10.0.0.3/24").mtu(65_536))
            .cable("link", "client", "missing");
        let message = builder.validate().unwrap_err().to_string();
        assert!(message.starts_with("invalid lab configuration (9 problems):"));
        for expected in [
            "node \"client\": invalid CIDR \"10.0.0.300/24\"",
            "node \"client\": invalid CIDR \"10.0.0.2\"",
            "node \"client\": invalid gateway IP \"not-an-ip\"",
            "node \"client\": invalid route destination \"10.20.0.0/40\"",
            "node \"client\": invalid route next-hop \"nowhere\"",
            "node \"client\": invalid host IP \"999.0.0.1\"",
            "node \"client\" MTU 67 is outside 68..=65535",
            "node \"server\" MTU 65536 is outside 68..=65535",
            "cable \"link\" references unknown endpoint \"missing\"",
        ] {
            assert!(message.contains(expected), "{expected} not in {message}");
        }
        assert_eq!(builder.build().err().unwrap().to_string(), message);

        Lab::builder()
            .node("edge", |n| {
                n.ip("10.0.0.2/24")
                    .mtu(68)
                    .route("10.20.0.0/16", "10.0.0.1")
            })
            .node("jumbo", |n| n.ip("10.0.0.3/24").mtu(65_535))
            .validate()
            .unwrap();
    }

    #[test]
    fn refuses_duplicate_ipv4_addresses_across_and_within_nodes() {
        let across = Lab::builder()
            .node("a", |n| n.ip("10.0.0.2/24"))
            .router("b", |n| n.ip("10.1.0.1/24").ip("10.0.0.2/16"));
        assert!(
            across
                .validate()
                .unwrap_err()
                .to_string()
                .contains("nodes \"a\" and \"b\" share IPv4 address 10.0.0.2")
        );
        let within = Lab::builder().node("a", |n| n.ip("10.0.0.2/24").ip("10.0.0.2/24"));
        assert!(
            within
                .validate()
                .unwrap_err()
                .to_string()
                .contains("node \"a\" assigns IPv4 address 10.0.0.2 more than once")
        );
    }

    #[test]
    fn refuses_switch_loops_and_accepts_switch_trees() {
        let switches = || {
            Lab::builder()
                .node("host", |n| n.ip("10.0.0.2/24"))
                .switch("s1")
                .switch("s2")
                .switch("s3")
                .cable("access", "host", "s1")
                .cable("t12", "s1", "s2")
                .cable("t23", "s2", "s3")
        };
        switches().validate().unwrap();
        // A node may reach two switches: it does not bridge frames between its cables.
        switches().cable("backup", "host", "s3").validate().unwrap();

        let ring = switches().cable("t31", "s3", "s1").validate().unwrap_err();
        assert!(
            ring.to_string()
                .contains("cable \"t31\" closes a loop between virtual switches \"s3\" and \"s1\""),
            "{ring}"
        );
        let parallel = switches().cable("t12b", "s2", "s1").validate().unwrap_err();
        assert!(
            parallel
                .to_string()
                .contains("cable \"t12b\" closes a loop"),
            "{parallel}"
        );
    }

    #[test]
    fn shell_quote_allocate_mac_24bit_and_parse_cidr_boundaries() {
        assert_eq!(shell_quote("plain"), "'plain'");
        assert_eq!(shell_quote("a'b c"), r"'a'\''b c'");

        assert_eq!(allocate_mac(0), [0x52, 0x54, 0x10, 0x00, 0x00, 0x01]);
        assert_eq!(allocate_mac(255), [0x52, 0x54, 0x10, 0x00, 0x01, 0x00]);
        assert_eq!(allocate_mac(65_535), [0x52, 0x54, 0x10, 0x01, 0x00, 0x00]);
        assert_ne!(allocate_mac(0), allocate_mac(65_536));

        let c0 = parse_cidr("0.0.0.0/0").unwrap();
        assert_eq!(c0.prefix_len, 0);
        let c32 = parse_cidr("192.0.2.9/32").unwrap();
        assert_eq!(c32.ip, Ipv4Addr::new(192, 0, 2, 9));
        assert_eq!(c32.prefix_len, 32);
        assert!(parse_cidr("192.0.2.9/33").is_err());
        assert!(parse_cidr("192.0.2.9").is_err());
    }
}
