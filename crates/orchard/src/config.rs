//! Strongly-typed `Config` loaded from `--config`, `$ORCHARD_CONFIG`, or
//! `/etc/nix-orchard/config.json`.

use crate::json::{self, JsonValue};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

pub const DEFAULT_CONFIG_PATH: &str = "/etc/nix-orchard/config.json";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    SshNg,
    ExternalBuilder,
}

impl Mode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Mode::SshNg => "ssh-ng",
            Mode::ExternalBuilder => "external-builder",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "ssh-ng" => Ok(Mode::SshNg),
            "external-builder" => Ok(Mode::ExternalBuilder),
            other => Err(format!("invalid mode '{other}' (expected 'ssh-ng' or 'external-builder')")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    CloudHypervisor,
    Qemu,
}

impl Backend {
    pub fn as_str(&self) -> &'static str {
        match self {
            Backend::CloudHypervisor => "cloud-hypervisor",
            Backend::Qemu => "qemu",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "cloud-hypervisor" => Ok(Backend::CloudHypervisor),
            "qemu" => Ok(Backend::Qemu),
            other => Err(format!("invalid backend '{other}' (expected 'cloud-hypervisor' or 'qemu')")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Compression {
    Auto,
    None,
    Zstd,
    Xz,
    Gzip,
    Bzip2,
}

impl Compression {
    pub fn as_str(&self) -> &'static str {
        match self {
            Compression::Auto => "auto",
            Compression::None => "none",
            Compression::Zstd => "zstd",
            Compression::Xz => "xz",
            Compression::Gzip => "gzip",
            Compression::Bzip2 => "bzip2",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "auto" => Ok(Compression::Auto),
            "none" => Ok(Compression::None),
            "zstd" => Ok(Compression::Zstd),
            "xz" => Ok(Compression::Xz),
            "gzip" => Ok(Compression::Gzip),
            "bzip2" => Ok(Compression::Bzip2),
            other => Err(format!("invalid compression '{other}'")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactSpec {
    pub path: Option<PathBuf>,
    pub url: Option<String>,
    pub sha256: Option<String>,
    pub compression: Compression,
    pub extract_member: Option<String>,
    pub headers_file: Option<PathBuf>,
}

impl ArtifactSpec {
    pub fn needs_fetch(&self) -> bool {
        if self.url.is_some() || self.extract_member.is_some() {
            return true;
        }
        if self.compression != Compression::None {
            if self.compression != Compression::Auto {
                return true;
            }
            if let Some(p) = &self.path {
                let s = p.to_string_lossy();
                if s.ends_with(".zst")
                    || s.ends_with(".zstd")
                    || s.ends_with(".xz")
                    || s.ends_with(".gz")
                    || s.ends_with(".tgz")
                    || s.ends_with(".bz2")
                {
                    return true;
                }
            }
        }
        false
    }

    fn from_json(v: &JsonValue, field_name: &str) -> Result<Self, String> {
        if let Some(s) = v.as_str() {
            let is_url = s.starts_with("http://") || s.starts_with("https://") || s.starts_with("file://");
            return Ok(ArtifactSpec {
                path: if is_url { None } else { Some(PathBuf::from(s)) },
                url: if is_url { Some(s.to_string()) } else { None },
                sha256: None,
                compression: Compression::Auto,
                extract_member: None,
                headers_file: None,
            });
        }
        if v.as_object().is_none() {
            return Err(format!("{field_name}: expected string or object"));
        }
        let path = opt_str(v, "path").map(PathBuf::from);
        let url = opt_str(v, "url").map(String::from);
        let sha256 = opt_str(v, "sha256").map(String::from);
        let compression = match opt_str(v, "compression") {
            Some(c) => Compression::parse(c)?,
            None => Compression::Auto,
        };
        let extract_member = opt_str(v, "extract_member").map(String::from);
        let headers_file = opt_str(v, "headers_file").map(PathBuf::from);
        Ok(ArtifactSpec {
            path,
            url,
            sha256,
            compression,
            extract_member,
            headers_file,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resources {
    pub cpus: u32,
    pub vm_vcpus: u32,
    pub vm_memory_mib: u32,
    pub cma_mib: u32,
    pub fki_reserve_mib: u32,
    pub xnu_ram_mib: u32,
    pub boot_args: String,
}

/// CMA pools at least this large are pinned at 4 GiB (`cma=<n>M@4G`).
const CMA_AT_4G_MIN_MIB: u32 = 2560;
/// Guest Linux RAM kept below the 4 GiB CMA base (1 GiB..4 GiB).
const GUEST_LOW_MIB: u32 = 3072;
/// Fixed slack above the CMA window for initrd, FDT and early allocations.
const CMA_TOP_SLACK_MIB: u32 = 512;

impl Resources {
    /// Smallest VM RAM that lets the guest reserve `cma=<cma>M@4G`.
    ///
    /// arm64 `bootmem_init()` runs `sparse_init()` before `dma_contiguous_reserve()`,
    /// and memblock allocates top-down: the memmap (~RAM/64), initrd and FDT land
    /// above the CMA window first. A fixed headroom therefore fails as RAM grows
    /// (256 MiB broke at 16 GiB); `low / 32` covers the memmap with 2x margin.
    pub fn min_vm_memory_mib(cma_mib: u32) -> u32 {
        if cma_mib >= CMA_AT_4G_MIN_MIB {
            let low = cma_mib + GUEST_LOW_MIB;
            low + CMA_TOP_SLACK_MIB + low / 32
        } else {
            cma_mib + 2048
        }
    }

    pub fn cma_kernel_arg(&self) -> String {
        if self.cma_mib >= CMA_AT_4G_MIN_MIB {
            format!("cma={}M@4G", self.cma_mib)
        } else {
            format!("cma={}M", self.cma_mib)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageMode {
    Overlay,
    Direct,
}

impl StorageMode {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "overlay" => Ok(StorageMode::Overlay),
            "direct" => Ok(StorageMode::Direct),
            other => Err(format!("invalid storage.mode '{other}'")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageConfig {
    pub mode: StorageMode,
    pub cache_mode: String,
    pub extra_store_disk_gib: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetMode {
    User,
    Tap,
}

impl NetMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            NetMode::User => "user",
            NetMode::Tap => "tap",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "user" => Ok(NetMode::User),
            "tap" => Ok(NetMode::Tap),
            other => Err(format!("invalid networking.mode '{other}'")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkConfig {
    pub mode: NetMode,
    pub ssh_bind: String,
    pub ssh_port: u16,
    pub tap_interface: String,
    pub extra_host_forwards: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshConfig {
    pub user: String,
    pub host_alias: String,
    pub target_address: Option<String>,
    pub private_key_file: Option<PathBuf>,
    pub auto_generate_key: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LifecycleMode {
    Persistent,
    Ephemeral,
}

impl LifecycleMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            LifecycleMode::Persistent => "persistent",
            LifecycleMode::Ephemeral => "ephemeral",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "persistent" => Ok(LifecycleMode::Persistent),
            "ephemeral" => Ok(LifecycleMode::Ephemeral),
            other => Err(format!("invalid lifecycle.mode '{other}'")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestoreMode {
    Auto,
    Copy,
    Ondemand,
}

impl RestoreMode {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "auto" => Ok(RestoreMode::Auto),
            "copy" => Ok(RestoreMode::Copy),
            "ondemand" => Ok(RestoreMode::Ondemand),
            other => Err(format!("invalid restore_mode '{other}'")),
        }
    }

    pub fn resolve(self) -> &'static str {
        match self {
            RestoreMode::Copy => "copy",
            RestoreMode::Ondemand => "ondemand",
            RestoreMode::Auto => {
                if crate::sys::supports_unprivileged_userfaultfd() {
                    "ondemand"
                } else {
                    "copy"
                }
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LifecycleConfig {
    pub mode: LifecycleMode,
    pub idle_timeout_sec: u64,
    pub boot_timeout_sec: u64,
    pub internal_ssh_port: u16,
    pub snapshot_enable: bool,
    pub snapshot_auto_warm: bool,
    pub restore_mode: RestoreMode,
    pub sync_clock_on_wake: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoPacMode {
    Auto,
    Always,
    Never,
}

impl NoPacMode {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "auto" => Ok(NoPacMode::Auto),
            "always" => Ok(NoPacMode::Always),
            "never" => Ok(NoPacMode::Never),
            other => Err(format!(
                "invalid provisioning.nopac '{other}' (expected 'auto', 'always', or 'never')"
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvisioningConfig {
    pub enabled: bool,
    pub ipsw_url: Option<String>,
    pub ipsw_path: Option<PathBuf>,
    pub ramdisk_sha256: Option<String>,
    pub image_size_mib: u64,
    /// `disk0s2`, the HFSX store image partition.
    pub store_image_mib: u64,
    /// `disk0s3`, the HFSX scratch partition the guest unions over the store.
    pub scratch_mib: u64,
    pub nopac: NoPacMode,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalBuilderConfig {
    pub max_concurrent_vms: usize,
    pub timeout_sec: u64,
    pub restore_mode: RestoreMode,
    pub snapshot_dir: PathBuf,
    /// Size of the per-build stream disk (the guest's `/dev/rmd0`).
    pub stream_disk_mib: u64,
    /// Re-capture the warm snapshot when its store image is stale (`auto_refresh`).
    pub auto_refresh: bool,
    pub auto_refresh_miss_mib: u64,
    pub auto_refresh_min_interval_sec: u64,
    pub auto_refresh_idle_sec: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolPaths {
    pub cloud_hypervisor: String,
    pub passt: String,
    pub qemu: String,
    pub ssh: String,
    pub ssh_keygen: String,
    pub nix: String,
    /// Must keep the `nix-store` name: `nix` dispatches on argv[0].
    pub nix_store: String,
    pub curl: String,
    pub tar: String,
    pub zstd: String,
    pub xz: String,
    pub gzip: String,
    pub bzip2: String,
    pub ipsw: String,
    pub sgdisk: String,
    pub guest_kernel: PathBuf,
    pub guest_base_initrd: PathBuf,
    pub provision_initrd: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub version: u32,
    pub mode: Mode,
    pub backend: Backend,
    pub state_dir: PathBuf,
    pub runtime_dir: PathBuf,
    pub control_socket: PathBuf,
    pub console_log_file: PathBuf,
    pub disk_image: Option<ArtifactSpec>,
    pub kernel_collection: ArtifactSpec,
    pub root_uuid: Option<String>,
    pub resources: Resources,
    pub storage: StorageConfig,
    pub networking: NetworkConfig,
    pub ssh: SshConfig,
    pub lifecycle: LifecycleConfig,
    pub provisioning: ProvisioningConfig,
    pub external_builder: ExternalBuilderConfig,
    pub tools: ToolPaths,
    /// The file this config was loaded from; empty when parsed from a string.
    pub config_path: PathBuf,
}

fn opt_str<'a>(v: &'a JsonValue, key: &str) -> Option<&'a str> {
    match v.get(key) {
        Some(JsonValue::String(s)) if !s.is_empty() => Some(s.as_str()),
        _ => None,
    }
}

impl Config {
    pub fn resolve_path(cli_override: Option<&Path>) -> PathBuf {
        if let Some(p) = cli_override {
            return p.to_path_buf();
        }
        if let Ok(env_p) = std::env::var("ORCHARD_CONFIG") {
            if !env_p.is_empty() {
                return PathBuf::from(env_p);
            }
        }
        PathBuf::from(DEFAULT_CONFIG_PATH)
    }

    pub fn load(path: &Path) -> Result<Self, String> {
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("failed to read config {}: {e}", path.display()))?;
        let mut cfg = Self::from_json_str(&raw)?;
        cfg.config_path = path.to_path_buf();
        Ok(cfg)
    }

    pub fn from_json_str(raw: &str) -> Result<Self, String> {
        let root = json::parse(raw).map_err(|e| format!("failed to parse config JSON: {e}"))?;
        if root.as_object().is_none() {
            return Err("config root must be a JSON object".into());
        }

        let version = root.get_u32("version").unwrap_or(1);
        if version != 1 {
            return Err(format!("unsupported config version {version} (expected 1)"));
        }

        let mode = match opt_str(&root, "mode") {
            Some(s) => Mode::parse(s)?,
            None => Mode::ExternalBuilder,
        };
        let backend = match opt_str(&root, "backend") {
            Some(s) => Backend::parse(s)?,
            None => Backend::CloudHypervisor,
        };

        let state_dir = PathBuf::from(opt_str(&root, "state_dir").unwrap_or("/var/lib/nix-orchard"));
        let runtime_dir = PathBuf::from(opt_str(&root, "runtime_dir").unwrap_or("/run/nix-orchard"));
        let control_socket = match opt_str(&root, "control_socket") {
            Some(s) => PathBuf::from(s),
            None => runtime_dir.join("control.sock"),
        };
        let console_log_file = PathBuf::from(
            opt_str(&root, "console_log_file").unwrap_or("/var/log/nix-orchard/console.log"),
        );

        let disk_image = match root.get("disk_image") {
            None | Some(JsonValue::Null) => None,
            Some(JsonValue::String(s)) if s.is_empty() || s == "auto" => None,
            Some(v) => Some(ArtifactSpec::from_json(v, "disk_image")?),
        };
        let kernel_collection = root
            .get("kernel_collection")
            .ok_or_else(|| "missing required 'kernel_collection'".to_string())
            .and_then(|v| ArtifactSpec::from_json(v, "kernel_collection"))?;

        let root_uuid = match opt_str(&root, "root_uuid") {
            Some(s) if s != "auto" => Some(s.to_string()),
            _ => None,
        };

        let res = root.get("resources").unwrap_or(&JsonValue::Null);
        let cpus = res.get_u32("cpus").unwrap_or(8);
        let vm_vcpus = res.get_u32("vm_vcpus").unwrap_or(cpus + 2);
        let xnu_ram_mib = res.get_u32("xnu_ram_mib").unwrap_or(8192);
        let fki_reserve_mib = res.get_u32("fki_reserve_mib").unwrap_or(xnu_ram_mib + 512);
        let cma_mib = res.get_u32("cma_mib").unwrap_or(fki_reserve_mib + 512);
        let vm_memory_mib = res
            .get_u32("vm_memory_mib")
            .unwrap_or_else(|| Resources::min_vm_memory_mib(cma_mib));
        let default_boot_args = if mode == Mode::ExternalBuilder {
            "amfi_get_out_of_my_way=1 cs_enforcement_disable=1 lp-sip0=2050"
        } else {
            "amfi_get_out_of_my_way=1 lp-sip0=2050"
        };
        let boot_args = opt_str(res, "boot_args").unwrap_or(default_boot_args).to_string();

        let resources = Resources {
            cpus,
            vm_vcpus,
            vm_memory_mib,
            cma_mib,
            fki_reserve_mib,
            xnu_ram_mib,
            boot_args,
        };

        let st = root.get("storage").unwrap_or(&JsonValue::Null);
        let storage = StorageConfig {
            mode: match opt_str(st, "mode") {
                Some(s) => StorageMode::parse(s)?,
                None => StorageMode::Overlay,
            },
            cache_mode: opt_str(st, "cache_mode").unwrap_or("writeback").to_string(),
            extra_store_disk_gib: st.get_u64("extra_store_disk_gib").unwrap_or(0),
        };

        let net = root.get("networking").unwrap_or(&JsonValue::Null);
        let extra_host_forwards = net
            .get_array("extra_host_forwards")
            .map(|arr| {
                arr.iter()
                    .filter_map(|item| item.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default();
        let networking = NetworkConfig {
            mode: match opt_str(net, "mode") {
                Some(s) => NetMode::parse(s)?,
                None => NetMode::User,
            },
            ssh_bind: opt_str(net, "ssh_bind").unwrap_or("127.0.0.1").to_string(),
            ssh_port: net.get_u16("ssh_port").unwrap_or(2222),
            tap_interface: opt_str(net, "tap_interface").unwrap_or("tap-orchard").to_string(),
            extra_host_forwards,
        };

        let ssh_v = root.get("ssh").unwrap_or(&JsonValue::Null);
        let ssh = SshConfig {
            user: opt_str(ssh_v, "user").unwrap_or("builder").to_string(),
            host_alias: opt_str(ssh_v, "host_alias").unwrap_or("orchard").to_string(),
            target_address: opt_str(ssh_v, "target_address").map(String::from),
            private_key_file: opt_str(ssh_v, "private_key_file").map(PathBuf::from),
            auto_generate_key: ssh_v.get_bool("auto_generate_key").unwrap_or(true),
        };

        let lc = root.get("lifecycle").unwrap_or(&JsonValue::Null);
        let lifecycle = LifecycleConfig {
            mode: match opt_str(lc, "mode") {
                Some(s) => LifecycleMode::parse(s)?,
                None => LifecycleMode::Persistent,
            },
            idle_timeout_sec: lc.get_u64("idle_timeout_sec").unwrap_or(180),
            boot_timeout_sec: lc.get_u64("boot_timeout_sec").unwrap_or(90),
            internal_ssh_port: lc.get_u16("internal_ssh_port").unwrap_or(12222),
            snapshot_enable: lc.get_bool("snapshot_enable").unwrap_or(true),
            snapshot_auto_warm: lc.get_bool("snapshot_auto_warm").unwrap_or(true),
            restore_mode: match opt_str(lc, "restore_mode") {
                Some(s) => RestoreMode::parse(s)?,
                None => RestoreMode::Auto,
            },
            sync_clock_on_wake: lc.get_bool("sync_clock_on_wake").unwrap_or(true),
        };

        let prov = root.get("provisioning").unwrap_or(&JsonValue::Null);
        let provisioning = ProvisioningConfig {
            enabled: prov.get_bool("enabled").unwrap_or(disk_image.is_none()),
            ipsw_url: opt_str(prov, "ipsw_url").map(String::from),
            ipsw_path: opt_str(prov, "ipsw_path").map(PathBuf::from),
            ramdisk_sha256: opt_str(prov, "ramdisk_sha256").map(String::from),
            image_size_mib: prov.get_u64("image_size_mib").unwrap_or(10240).max(512),
            store_image_mib: prov.get_u64("store_image_mib").unwrap_or(32768).max(64),
            scratch_mib: prov.get_u64("scratch_mib").unwrap_or(65536).max(64),
            nopac: match opt_str(prov, "nopac") {
                Some(s) => NoPacMode::parse(s)?,
                None => NoPacMode::Auto,
            },
        };

        let eb = root.get("external_builder").unwrap_or(&JsonValue::Null);
        let external_builder = ExternalBuilderConfig {
            max_concurrent_vms: eb.get_usize("max_concurrent_vms").unwrap_or(2).max(1),
            timeout_sec: eb.get_u64("timeout_sec").unwrap_or(3600),
            restore_mode: match opt_str(eb, "restore_mode") {
                Some(s) => RestoreMode::parse(s)?,
                None => RestoreMode::Auto,
            },
            snapshot_dir: match opt_str(eb, "snapshot_dir") {
                Some(s) => PathBuf::from(s),
                None => state_dir.join("external-snapshot"),
            },
            stream_disk_mib: eb.get_u64("stream_disk_mib").unwrap_or(65536).max(2),
            auto_refresh: eb.get_bool("auto_refresh").unwrap_or(true),
            auto_refresh_miss_mib: eb.get_u64("auto_refresh_miss_mib").unwrap_or(256),
            auto_refresh_min_interval_sec: eb
                .get_u64("auto_refresh_min_interval_sec")
                .unwrap_or(1800),
            auto_refresh_idle_sec: eb.get_u64("auto_refresh_idle_sec").unwrap_or(60),
        };

        let t = root.get("tools").unwrap_or(&JsonValue::Null);
        let tools = ToolPaths {
            cloud_hypervisor: opt_str(t, "cloud_hypervisor")
                .unwrap_or("cloud-hypervisor")
                .to_string(),
            passt: opt_str(t, "passt").unwrap_or("passt").to_string(),
            qemu: opt_str(t, "qemu").unwrap_or("qemu-system-aarch64").to_string(),
            ssh: opt_str(t, "ssh").unwrap_or("ssh").to_string(),
            ssh_keygen: opt_str(t, "ssh_keygen").unwrap_or("ssh-keygen").to_string(),
            nix: opt_str(t, "nix").unwrap_or("nix").to_string(),
            nix_store: opt_str(t, "nix_store").unwrap_or("nix-store").to_string(),
            curl: opt_str(t, "curl").unwrap_or("curl").to_string(),
            tar: opt_str(t, "tar").unwrap_or("tar").to_string(),
            zstd: opt_str(t, "zstd").unwrap_or("zstd").to_string(),
            xz: opt_str(t, "xz").unwrap_or("xz").to_string(),
            gzip: opt_str(t, "gzip").unwrap_or("gzip").to_string(),
            bzip2: opt_str(t, "bzip2").unwrap_or("bzip2").to_string(),
            ipsw: opt_str(t, "ipsw").unwrap_or("ipsw").to_string(),
            sgdisk: opt_str(t, "sgdisk").unwrap_or("sgdisk").to_string(),
            guest_kernel: PathBuf::from(opt_str(t, "guest_kernel").unwrap_or("")),
            guest_base_initrd: PathBuf::from(opt_str(t, "guest_base_initrd").unwrap_or("")),
            provision_initrd: PathBuf::from(opt_str(t, "provision_initrd").unwrap_or("")),
        };

        let cfg = Config {
            version,
            mode,
            backend,
            state_dir,
            runtime_dir,
            control_socket,
            console_log_file,
            disk_image,
            kernel_collection,
            root_uuid,
            resources,
            storage,
            networking,
            ssh,
            lifecycle,
            provisioning,
            external_builder,
            tools,
            config_path: PathBuf::new(),
        };
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), String> {
        match &self.disk_image {
            Some(spec) => {
                if spec.path.is_some() == spec.url.is_some() {
                    return Err("disk_image must set exactly one of 'path' or 'url'".into());
                }
            }
            None => {
                if self.mode != Mode::ExternalBuilder || !self.provisioning.enabled {
                    return Err(
                        "disk_image is required unless mode = 'external-builder' with provisioning enabled"
                            .into(),
                    );
                }
            }
        }
        if self.kernel_collection.path.is_some() == self.kernel_collection.url.is_some() {
            return Err("kernel_collection must set exactly one of 'path' or 'url'".into());
        }
        if self.resources.vm_vcpus <= self.resources.cpus {
            return Err(format!(
                "resources.vm_vcpus ({}) must be > resources.cpus ({})",
                self.resources.vm_vcpus, self.resources.cpus
            ));
        }
        if !(self.resources.vm_memory_mib > self.resources.cma_mib
            && self.resources.cma_mib > self.resources.fki_reserve_mib
            && self.resources.fki_reserve_mib > self.resources.xnu_ram_mib)
        {
            return Err(
                "memory hierarchy must satisfy vm_memory_mib > cma_mib > fki_reserve_mib > xnu_ram_mib"
                    .into(),
            );
        }
        let min_vm = Resources::min_vm_memory_mib(self.resources.cma_mib);
        if self.resources.cma_mib >= CMA_AT_4G_MIN_MIB && self.resources.vm_memory_mib < min_vm {
            return Err(format!(
                "with cma_mib >= {CMA_AT_4G_MIN_MIB} (@4G), vm_memory_mib ({}) must be >= {min_vm} \
                 (guest memmap/initrd are allocated above the CMA window before it is reserved)",
                self.resources.vm_memory_mib
            ));
        }
        if self.mode == Mode::ExternalBuilder && self.backend != Backend::CloudHypervisor {
            return Err("mode 'external-builder' requires backend 'cloud-hypervisor'".into());
        }
        Ok(())
    }

    pub fn resolved_disk_path(&self) -> PathBuf {
        match &self.disk_image {
            None => self.state_dir.join("base-disk.img"),
            Some(spec) => {
                if spec.needs_fetch() {
                    self.state_dir.join("base-disk.img")
                } else {
                    spec.path
                        .clone()
                        .unwrap_or_else(|| self.state_dir.join("base-disk.img"))
                }
            }
        }
    }

    pub fn resolved_kc_path(&self) -> PathBuf {
        if self.kernel_collection.needs_fetch() {
            self.state_dir.join("kernel-collection.bin")
        } else {
            self.kernel_collection
                .path
                .clone()
                .unwrap_or_else(|| self.state_dir.join("kernel-collection.bin"))
        }
    }

    pub fn resolved_kit_json_path(&self) -> PathBuf {
        self.state_dir.join("kernel-collection.kit.json")
    }

    /// Return the configured `root_uuid` (uppercased for XNU IOKit GPTSCHEME
    /// case-sensitive matching), or auto-detect GPT partition 1's GUID from
    /// `resolved_disk_path()`.
    pub fn effective_root_uuid(&self) -> Result<String, String> {
        if let Some(u) = &self.root_uuid {
            return Ok(u.to_ascii_uppercase());
        }
        crate::storage::read_gpt_partition_uuid(&self.resolved_disk_path())
    }

    pub fn effective_ssh_key(&self) -> PathBuf {
        self.ssh
            .private_key_file
            .clone()
            .unwrap_or_else(|| self.state_dir.join("ssh").join("id_ed25519"))
    }

    pub fn ssh_snapshot_dir(&self) -> PathBuf {
        self.state_dir.join("snapshot")
    }

    pub fn snapshot_dir(&self) -> PathBuf {
        match self.mode {
            Mode::ExternalBuilder => self.external_builder.snapshot_dir.clone(),
            Mode::SshNg => self.ssh_snapshot_dir(),
        }
    }

    pub fn initrd_cache_dir(&self) -> PathBuf {
        self.state_dir.join("initrd-cache")
    }

    /// Deterministic snapshot fingerprint capturing base disk, KC, guest kernel,
    /// base initrd, UUID, resource sizing, and boot args so snapshots auto-invalidate.
    pub fn snapshot_fingerprint(&self) -> String {
        let disk_sig = file_stat_sig(&self.resolved_disk_path());
        let kc_sig = file_stat_sig(&self.resolved_kc_path());
        let kern_sig = file_stat_sig(&self.tools.guest_kernel);
        let initrd_sig = file_stat_sig(&self.tools.guest_base_initrd);
        let eff_uuid = self
            .effective_root_uuid()
            .unwrap_or_else(|_| "auto".to_string());
        format!(
            "v4|mode={}|disk={}|kc={}|kernel={}:{}|initrd={}:{}|uuid={}|vcpus={}|cpus={}|mem={}|cma={}|fki_r={}|xnu_r={}|net={}|store={}|stream_mib={}|args={}",
            self.mode.as_str(),
            disk_sig,
            kc_sig,
            self.tools.guest_kernel.display(),
            kern_sig,
            self.tools.guest_base_initrd.display(),
            initrd_sig,
            eff_uuid,
            self.resources.vm_vcpus,
            self.resources.cpus,
            self.resources.vm_memory_mib,
            self.resources.cma_mib,
            self.resources.fki_reserve_mib,
            self.resources.xnu_ram_mib,
            self.networking.mode.as_str(),
            self.storage.extra_store_disk_gib,
            self.external_builder.stream_disk_mib,
            self.resources.boot_args,
        )
    }
}

pub fn file_stat_sig(path: &Path) -> String {
    match fs::metadata(path) {
        Ok(m) => format!("{}:{}", m.len(), m.mtime()),
        Err(_) => "missing".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn min_vm_memory_scales_headroom_above_cma_window() {
        // memoryGiB = 12 defaults: cma 13312 -> 17408 (16640 = old +3328 failed in-guest)
        assert_eq!(Resources::min_vm_memory_mib(13312), 17408);
        assert_eq!(Resources::min_vm_memory_mib(9216), 13184);
        assert_eq!(Resources::min_vm_memory_mib(2048), 4096);
        let base = 13312 + 3072;
        for cma in [4096u32, 13312, 32768, 65536] {
            let headroom = Resources::min_vm_memory_mib(cma) - (cma + 3072);
            let memmap = (cma + 3072) / 64;
            assert!(headroom >= 2 * memmap + 512, "cma={cma} headroom={headroom}");
        }
        assert!(Resources::min_vm_memory_mib(13312) > base + 256);
    }

    #[test]
    fn rejects_vm_memory_too_small_for_cma_at_4g() {
        let cfg = |vm: u32| {
            format!(
                r#"{{"mode":"external-builder","backend":"cloud-hypervisor",
                    "disk_image":"/tmp/d.img","kernel_collection":"/tmp/kc.bin",
                    "root_uuid":"11111111-2222-3333-4444-555555555555",
                    "tools":{{"guest_kernel":"/k","guest_base_initrd":"/i"}},
                    "resources":{{"cpus":8,"vm_vcpus":10,"vm_memory_mib":{vm},
                    "cma_mib":13312,"fki_reserve_mib":12800,"xnu_ram_mib":12288}}}}"#
            )
        };
        let err = Config::from_json_str(&cfg(16640))
            .and_then(|c| c.validate())
            .unwrap_err();
        assert!(err.contains("must be >= 17408"), "{err}");
        Config::from_json_str(&cfg(17408)).and_then(|c| c.validate()).unwrap();
    }

    #[test]
    fn parses_external_builder_config() {
        let json_cfg = r#"{
          "version": 1,
          "mode": "external-builder",
          "backend": "cloud-hypervisor",
          "state_dir": "/var/lib/nix-orchard",
          "disk_image": "/var/lib/nix-orchard/macos-ext.img",
          "kernel_collection": {"path": "/var/lib/nix-orchard/kc-free.bin"},
          "root_uuid": "11111111-2222-3333-4444-555555555555",
          "resources": {
            "cpus": 4,
            "vm_vcpus": 6,
            "vm_memory_mib": 8448,
            "cma_mib": 4608,
            "fki_reserve_mib": 4096,
            "xnu_ram_mib": 3584,
            "boot_args": "amfi_get_out_of_my_way=1 cs_enforcement_disable=1 lp-sip0=2050"
          },
          "external_builder": {
            "max_concurrent_vms": 3,
            "timeout_sec": 1800,
            "restore_mode": "auto"
          },
          "tools": {
            "guest_kernel": "/nix/store/xxx-linux/Image",
            "guest_base_initrd": "/nix/store/yyy-initrd/base-initrd.cpio.gz"
          }
        }"#;
        let cfg = Config::from_json_str(json_cfg).unwrap();
        assert_eq!(cfg.mode, Mode::ExternalBuilder);
        assert_eq!(cfg.backend, Backend::CloudHypervisor);
        assert_eq!(cfg.external_builder.max_concurrent_vms, 3);
        assert_eq!(cfg.control_socket, PathBuf::from("/run/nix-orchard/control.sock"));
        assert_eq!(cfg.resources.cma_kernel_arg(), "cma=4608M@4G");
        assert_eq!(
            cfg.resolved_disk_path(),
            PathBuf::from("/var/lib/nix-orchard/macos-ext.img")
        );
    }

    #[test]
    fn parses_auto_provision_external_builder_config() {
        let minimal = r#"{
          "version": 1,
          "kernel_collection": {
            "url": "https://example.invalid/apple-kc-kit.tar.gz",
            "extract_member": "apple-kc-kit/kc-free.bin"
          }
        }"#;
        let cfg = Config::from_json_str(minimal).unwrap();
        assert_eq!(cfg.mode, Mode::ExternalBuilder);
        assert!(cfg.disk_image.is_none());
        assert!(cfg.provisioning.enabled);
        assert!(cfg.root_uuid.is_none());
        assert!(cfg.lifecycle.snapshot_auto_warm);
        assert_eq!(
            cfg.resolved_disk_path(),
            PathBuf::from("/var/lib/nix-orchard/base-disk.img")
        );
    }

    #[test]
    fn snapshot_fingerprint_tracks_stream_disk_size() {
        let with_stream = |mib: u64| {
            Config::from_json_str(&format!(
                r#"{{"version": 1, "kernel_collection": "/tmp/kc.bin",
                     "external_builder": {{"stream_disk_mib": {mib}}}}}"#
            ))
            .unwrap()
            .snapshot_fingerprint()
        };
        assert_ne!(with_stream(65536), with_stream(4096));
    }

    #[test]
    fn rejects_invalid_memory_hierarchy() {
        let bad = r#"{
          "version": 1,
          "disk_image": "/tmp/a.img",
          "kernel_collection": "/tmp/kc.bin",
          "resources": {
            "cpus": 4,
            "vm_vcpus": 6,
            "vm_memory_mib": 4096,
            "cma_mib": 4608,
            "fki_reserve_mib": 4096,
            "xnu_ram_mib": 3584
          }
        }"#;
        assert!(Config::from_json_str(bad).is_err());
    }
}
