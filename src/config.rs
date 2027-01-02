use std::{
    collections::{HashMap, HashSet},
    fs,
    io::{Read, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    ops::{Deref, DerefMut},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, RwLock},
    time::{Duration, Instant, SystemTime},
};

use anyhow::{anyhow, Result};
use bytes::Bytes;
use rand::Rng;
use regex::Regex;
use serde as de;
use serde_derive::{Deserialize, Serialize};
use serde_json;
use sodiumoxide::base64;
use sodiumoxide::crypto::sign;
use zeroize::Zeroizing;

mod permanent_password;
pub mod app_rename;
// Its log notes serve the carry-over of a renamed app on every platform
#[cfg_attr(not(windows), allow(dead_code))]
mod service_dir;

pub use permanent_password::{
    compute_permanent_password_h1, decode_permanent_password_h1_from_storage,
    decode_preset_password_h1_from_storage, is_permanent_password_long_enough,
    local_permanent_password_storage_is_usable_for_auth,
    preset_permanent_password_storage_is_usable_for_auth, ENCRYPT_MAX_LEN,
    PERMANENT_PASSWORD_MIN_LEN,
};
use permanent_password::{
    decode_permanent_password_h1_from_hashed_storage, decrypt_permanent_password_str_or_original,
    encode_permanent_password_encrypted_storage_from_h1, password_is_empty_or_not_hashed,
    preset_permanent_password_storage_matches_plain, DEFAULT_SALT_LEN, PASSWORD_ENC_VERSION,
};

use crate::{
    compress::{compress, decompress},
    log,
    password_security::{
        decrypt_str_or_original, decrypt_vec_or_original, encrypt_str_or_original,
        encrypt_vec_or_original, symmetric_crypt,
    },
};

pub const RENDEZVOUS_TIMEOUT: u64 = 12_000;
pub const CONNECT_TIMEOUT: u64 = 18_000;
pub const READ_TIMEOUT: u64 = 18_000;
// https://github.com/quic-go/quic-go/issues/525#issuecomment-294531351
// https://datatracker.ietf.org/doc/html/draft-hamilton-early-deployment-quic-00#section-6.10
// 15 seconds is recommended by quic, though oneSIP recommend 25 seconds,
// https://www.onsip.com/voip-resources/voip-fundamentals/what-is-nat-keepalive
pub const REG_INTERVAL: i64 = 15_000;
pub const COMPRESS_LEVEL: i32 = 3;
const SERIAL: i32 = 3;

#[cfg(target_os = "macos")]
lazy_static::lazy_static! {
    pub static ref ORG: RwLock<String> = RwLock::new("sk.neode".to_owned());
}

type Size = (i32, i32, i32, i32);
type KeyPair = (Vec<u8>, Vec<u8>);

lazy_static::lazy_static! {
    static ref CONFIG: RwLock<Config> = RwLock::new(Config::load());
    static ref CONFIG2: RwLock<Config2> = RwLock::new(Config2::load());
    static ref LOCAL_CONFIG: RwLock<LocalConfig> = RwLock::new(LocalConfig::load());
    static ref STATUS: RwLock<Status> = RwLock::new(Status::load());
    static ref TRUSTED_DEVICES: RwLock<(Vec<TrustedDevice>, bool)> = Default::default();
    static ref ONLINE: Mutex<HashMap<String, i64>> = Default::default();
    pub static ref PROD_RENDEZVOUS_SERVER: RwLock<String> = RwLock::new("".to_owned());
    pub static ref EXE_RENDEZVOUS_SERVER: RwLock<String> = Default::default();
    pub static ref APP_NAME: RwLock<String> = RwLock::new("NeoDesk Desktop".to_owned());
    static ref KEY_PAIR: Mutex<Option<KeyPair>> = Default::default();
    /// The key read from the stored text beside it.
    static ref PACKET_KEY: Mutex<Option<(String, Arc<crate::hybrid::PrivateKey>)>> = Default::default();
    static ref USER_DEFAULT_CONFIG: RwLock<(UserDefaultConfig, Instant)> = RwLock::new((UserDefaultConfig::load(), Instant::now()));
    pub static ref NEW_STORED_PEER_CONFIG: Mutex<HashSet<String>> = Default::default();
    pub static ref DEFAULT_SETTINGS: RwLock<HashMap<String, String>> = Default::default();
    pub static ref OVERWRITE_SETTINGS: RwLock<HashMap<String, String>> = Default::default();
    pub static ref DEFAULT_DISPLAY_SETTINGS: RwLock<HashMap<String, String>> = Default::default();
    pub static ref OVERWRITE_DISPLAY_SETTINGS: RwLock<HashMap<String, String>> = Default::default();
    pub static ref DEFAULT_LOCAL_SETTINGS: RwLock<HashMap<String, String>> = Default::default();
    pub static ref OVERWRITE_LOCAL_SETTINGS: RwLock<HashMap<String, String>> = Default::default();
    pub static ref HARD_SETTINGS: RwLock<HashMap<String, String>> = Default::default();
    pub static ref BUILTIN_SETTINGS: RwLock<HashMap<String, String>> = Default::default();
}

/// Whether this process holds the device's secrets, see
/// [`Config::set_holds_secrets`].
static SECRETS_HOLDER: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);

/// A Unix desktop host receives its secrets from the root service.
static MEMORY_SECRETS: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Options that hold a secret of the device: the 2FA secret. Like the key
/// pair and the stored permanent password, they stay in the process that
/// holds the device's secrets (L442).
pub const SECRET_OPTIONS: &[&str] = &[keys::OPTION_2FA];

/// Options only the process that keeps them writes: the record of the
/// display settings Windows privacy mode changed, which the service writes
/// back beneath HKLM. Options or a config another process sends keep this
/// process's value of them, or their absence, and other processes don't get
/// them. Unlike [`SECRET_OPTIONS`] they are never handed over from a
/// profile, and an install that imports a profile ([`Config::import_profile`])
/// keeps the service's own value of them, or their absence.
pub const HOST_OPTIONS: &[&str] = &[keys::OPTION_REG_RECOVERY];

/// What an install's `--import-config` did, see [`Config::import_profile`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileImport {
    /// The profile's config has no ID or no key pair: nothing to take.
    Empty,
    /// The service holds a key pair already: it keeps its whole config.
    KeptServiceConfig,
    /// The profile's config and config2 went in where they were newer.
    Imported { config: bool, config2: bool },
}

/// The device's secrets that a process which does not hold them found in its
/// own config files, the copies an older version left in the person's
/// profile, for the process that holds them (L442).
#[derive(Default, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProfileSecrets {
    /// The key pair (secret key, public key).
    pub key_pair: Option<(Vec<u8>, Vec<u8>)>,
    /// The stored permanent password and its salt.
    pub permanent_password: Option<(String, String)>,
    /// Secret options by name, see [`SECRET_OPTIONS`].
    pub options: HashMap<String, String>,
    /// The unlock PIN of the settings (neodeskapp/neodesk#680). Not sent by
    /// versions before it.
    #[serde(default)]
    pub unlock_pin: Option<String>,
}

impl std::fmt::Debug for ProfileSecrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Names only: no secret goes into a log line
        f.debug_struct("ProfileSecrets")
            .field("key_pair", &self.key_pair.is_some())
            .field("permanent_password", &self.permanent_password.is_some())
            .field("options", &self.options.keys().collect::<Vec<_>>())
            .field("unlock_pin", &self.unlock_pin.is_some())
            .finish()
    }
}

impl ProfileSecrets {
    fn is_empty(&self) -> bool {
        self.key_pair.is_none()
            && self.permanent_password.is_none()
            && self.options.is_empty()
            && self.unlock_pin.is_none()
    }
}

/// Takes the secret options out of `options`.
fn remove_secret_options(options: &mut HashMap<String, String>) {
    for key in SECRET_OPTIONS {
        options.remove(*key);
    }
}

fn remove_host_options(options: &mut HashMap<String, String>) {
    for key in HOST_OPTIONS {
        options.remove(*key);
    }
}

/// Puts the [`HOST_OPTIONS`] of `from` into `options`, or takes them out of
/// `options` where `from` has none.
fn keep_host_options(options: &mut HashMap<String, String>, from: &HashMap<String, String>) {
    for key in HOST_OPTIONS {
        match from.get(*key) {
            Some(value) => {
                options.insert((*key).to_owned(), value.clone());
            }
            None => {
                options.remove(*key);
            }
        }
    }
}

/// Puts the secret options of `from` into `options` in place of any that
/// `options` has.
fn keep_secret_options(options: &mut HashMap<String, String>, from: &HashMap<String, String>) {
    remove_secret_options(options);
    for key in SECRET_OPTIONS {
        if let Some(value) = from.get(*key) {
            options.insert((*key).to_owned(), value.clone());
        }
    }
}

/// Whether `key_pair` is an Ed25519 secret key and the public key it
/// belongs to.
fn is_ed25519_key_pair((secret_key, public_key): &KeyPair) -> bool {
    let (Some(secret_key), Some(public_key)) = (
        sign::SecretKey::from_slice(secret_key),
        sign::PublicKey::from_slice(public_key),
    ) else {
        return false;
    };
    const PROBE: &[u8] = b"NeoDesk key pair check";
    sign::verify_detached(&sign::sign_detached(PROBE, &secret_key), PROBE, &public_key)
}

#[cfg(target_os = "android")]
lazy_static::lazy_static! {
    pub static ref ANDROID_RUSTLS_PLATFORM_VERIFIER_INITIALIZED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
}

lazy_static::lazy_static! {
    pub static ref APP_DIR: RwLock<String> = Default::default();
}

#[cfg(any(target_os = "android", target_os = "ios"))]
lazy_static::lazy_static! {
    pub static ref APP_HOME_DIR: RwLock<String> = Default::default();
}

pub const LINK_DOCS_HOME: &str = "https://github.com/neodeskapp/neodesk";
pub const LINK_DOCS_X11_REQUIRED: &str = "https://github.com/neodeskapp/neodesk";

/// Official desktop client product id reported to NeoDesk API (sysinfo / login).
pub const NEODESK_CLIENT_PRODUCT: &str = "neodesk-desktop";
/// On-disk / process executable stem (Windows: neodesk.exe). Display name is `APP_NAME`.
pub const EXE_NAME: &str = "neodesk";
/// URI scheme without spaces (APP_NAME may contain spaces).
pub const URI_SCHEME: &str = "neodesk";
/// Previous client scheme. Still accepted so existing `rustdesk://` links keep working.
pub const LEGACY_URI_SCHEME: &str = "rustdesk";

/// Upstream project this client is forked from (AGPL-3.0 attribution).
pub const UPSTREAM_PROJECT_NAME: &str = "RustDesk";
pub const UPSTREAM_REPO_URL: &str = "https://github.com/rustdesk/rustdesk";
/// Source code for this NeoDesk client build (AGPL corresponding source).
pub const FORK_REPO_URL: &str = "https://github.com/neodeskapp/neodesk-client";
pub const LICENSE_SPDX: &str = "AGPL-3.0-only";

lazy_static::lazy_static! {
    pub static ref HELPER_URL: HashMap<&'static str, &'static str> = HashMap::from([
        ("rustdesk docs home", LINK_DOCS_HOME),
        ("rustdesk docs x11-required", LINK_DOCS_X11_REQUIRED),
        ]);
}

const NUM_CHARS: &[char] = &['0', '1', '2', '3', '4', '5', '6', '7', '8', '9'];

const CHARS: &[char] = &[
    '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j', 'k',
    'm', 'n', 'p', 'q', 'r', 's', 't', 'u', 'v', 'w', 'x', 'y', 'z',
];

/// Empty: NeoDesk never falls back to public rustdesk.com rendezvous.
pub const RENDEZVOUS_SERVERS: &[&str] = &[];
/// Unused as a default peer/rendezvous key; kept only for legacy decode helpers.
/// Configure `key` via Network settings, deploy string, or `custom.txt`.
pub const RS_PUB_KEY: &str = "";

pub const RENDEZVOUS_PORT: i32 = 21116;
pub const RELAY_PORT: i32 = 21117;
pub const WS_RENDEZVOUS_PORT: i32 = 21118;
pub const WS_RELAY_PORT: i32 = 21119;

#[inline]
pub fn is_service_ipc_postfix(postfix: &str) -> bool {
    // `_service` is a protected cross-user IPC channel used by the root service.
    //
    // On Linux Wayland, input injection is implemented via uinput in the root service process.
    // The user `--server` process must be able to connect to these uinput IPC channels, so they
    // must share the same IPC parent directory as `_service`.
    postfix == "_service" || postfix == SERVICE_AUDIT_POSTFIX || postfix.starts_with("_uinput_")
}

/// The root service's channel for device audit records from the session
/// host it started (the client's device_audit.rs): in the same protected
/// folder as `_service`.
pub const SERVICE_AUDIT_POSTFIX: &str = "_service_audit";

// Keep Linux/macOS IPC parent directory rules in one place to avoid drift between
// `ipc_path()` and Unix `ipc_path_for_uid()`.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[inline]
fn ipc_parent_dir_for_uid(uid: u32, postfix: &str) -> String {
    // Use EXE_NAME (no spaces) so IPC sockets/pipes stay stable when APP_NAME is a display name.
    let app_name = EXE_NAME;
    if is_service_ipc_postfix(postfix) {
        format!("/tmp/{app_name}-service")
    } else {
        format!("/tmp/{app_name}-{uid}")
    }
}

macro_rules! serde_field_string {
    ($default_func:ident, $de_func:ident, $default_expr:expr) => {
        fn $default_func() -> String {
            $default_expr
        }

        fn $de_func<'de, D>(deserializer: D) -> Result<String, D::Error>
        where
            D: de::Deserializer<'de>,
        {
            let s: String =
                de::Deserialize::deserialize(deserializer).unwrap_or(Self::$default_func());
            if s.is_empty() {
                return Ok(Self::$default_func());
            }
            Ok(s)
        }
    };
}

macro_rules! serde_field_bool {
    ($struct_name: ident, $field_name: literal, $func: ident, $default: literal) => {
        #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
        pub struct $struct_name {
            #[serde(default = $default, rename = $field_name, deserialize_with = "deserialize_bool")]
            pub v: bool,
        }
        impl Default for $struct_name {
            fn default() -> Self {
                Self { v: Self::$func() }
            }
        }
        impl $struct_name {
            pub fn $func() -> bool {
                UserDefaultConfig::read($field_name) == "Y"
            }
        }
        impl Deref for $struct_name {
            type Target = bool;

            fn deref(&self) -> &Self::Target {
                &self.v
            }
        }
        impl DerefMut for $struct_name {
            fn deref_mut(&mut self) -> &mut Self::Target {
                &mut self.v
            }
        }
    };
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NetworkType {
    Direct,
    ProxySocks,
}

#[derive(Debug, Default, Serialize, Deserialize, Clone, PartialEq)]
pub struct Config {
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "deserialize_string"
    )]
    pub id: String, // use
    #[serde(default, deserialize_with = "deserialize_string")]
    enc_id: String, // store
    #[serde(default, deserialize_with = "deserialize_string")]
    password: String,
    #[serde(default, deserialize_with = "deserialize_string")]
    salt: String,
    #[serde(default, deserialize_with = "deserialize_keypair")]
    key_pair: KeyPair, // sk, pk
    /// The hybrid key that packets for this device are sealed to, as
    /// [`Config::packet_key`] stores it. A secret like the key pair.
    #[serde(
        default,
        deserialize_with = "deserialize_string",
        skip_serializing_if = "String::is_empty"
    )]
    packet_key: String,
    #[serde(default, deserialize_with = "deserialize_bool")]
    key_confirmed: bool,
    #[serde(default, deserialize_with = "deserialize_hashmap_string_bool")]
    keys_confirmed: HashMap<String, bool>,
}

#[derive(Debug, Default, PartialEq, Serialize, Deserialize, Clone)]
pub struct Socks5Server {
    #[serde(default, deserialize_with = "deserialize_string")]
    pub proxy: String,
    #[serde(default, deserialize_with = "deserialize_string")]
    pub username: String,
    #[serde(default, deserialize_with = "deserialize_string")]
    pub password: String,
}

// more variable configs
#[derive(Debug, Default, Serialize, Deserialize, Clone, PartialEq)]
pub struct Config2 {
    #[serde(default, deserialize_with = "deserialize_string")]
    rendezvous_server: String,
    #[serde(default, deserialize_with = "deserialize_i32")]
    nat_type: i32,
    #[serde(default, deserialize_with = "deserialize_i32")]
    serial: i32,
    #[serde(default, deserialize_with = "deserialize_string")]
    unlock_pin: String,
    #[serde(default, deserialize_with = "deserialize_string")]
    trusted_devices: String,
    // Trusts whose time is at or before this (ms) no longer count. A real
    // permanent password change or "remove all" sets it to now; a sync takes
    // the later of the two sides' values, so a password set on one side ends
    // the trusts on both without comparing passwords (neodeskapp/neodesk#1298).
    #[serde(default)]
    trusted_floor: i64,

    #[serde(default)]
    socks: Option<Socks5Server>,

    // the other scalar value must before this
    #[serde(default, deserialize_with = "deserialize_hashmap_string_string")]
    pub options: HashMap<String, String>,
}

#[derive(Debug, Default, Serialize, Deserialize, Clone, PartialEq)]
pub struct Resolution {
    pub w: i32,
    pub h: i32,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct PeerConfig {
    #[serde(default, deserialize_with = "deserialize_vec_u8")]
    pub password: Vec<u8>,
    #[serde(default, deserialize_with = "deserialize_size")]
    pub size: Size,
    #[serde(default, deserialize_with = "deserialize_size")]
    pub size_ft: Size,
    #[serde(default, deserialize_with = "deserialize_size")]
    pub size_pf: Size,
    #[serde(
        default = "PeerConfig::default_view_style",
        deserialize_with = "PeerConfig::deserialize_view_style",
        skip_serializing_if = "String::is_empty"
    )]
    pub view_style: String,
    // Image scroll style, scrolledge, scrollbar or scroll auto
    #[serde(
        default = "PeerConfig::default_scroll_style",
        deserialize_with = "PeerConfig::deserialize_scroll_style",
        skip_serializing_if = "String::is_empty"
    )]
    pub scroll_style: String,
    #[serde(
        default = "PeerConfig::default_edge_scroll_edge_thickness",
        deserialize_with = "PeerConfig::deserialize_edge_scroll_edge_thickness"
    )]
    pub edge_scroll_edge_thickness: i32,
    #[serde(
        default = "PeerConfig::default_image_quality",
        deserialize_with = "PeerConfig::deserialize_image_quality",
        skip_serializing_if = "String::is_empty"
    )]
    pub image_quality: String,
    #[serde(
        default = "PeerConfig::default_custom_image_quality",
        deserialize_with = "PeerConfig::deserialize_custom_image_quality",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub custom_image_quality: Vec<i32>,
    #[serde(flatten)]
    pub show_remote_cursor: ShowRemoteCursor,
    #[serde(flatten)]
    pub lock_after_session_end: LockAfterSessionEnd,
    #[serde(flatten)]
    pub terminal_persistent: TerminalPersistent,
    #[serde(flatten)]
    pub privacy_mode: PrivacyMode,
    #[serde(flatten)]
    pub allow_swap_key: AllowSwapKey,
    #[serde(default, deserialize_with = "deserialize_vec_i32_string_i32")]
    pub port_forwards: Vec<(i32, String, i32)>,
    #[serde(default, deserialize_with = "deserialize_i32")]
    pub direct_failures: i32,
    #[serde(flatten)]
    pub disable_audio: DisableAudio,
    #[serde(flatten)]
    pub disable_clipboard: DisableClipboard,
    #[serde(flatten)]
    pub enable_file_copy_paste: EnableFileCopyPaste,
    #[serde(flatten)]
    pub show_quality_monitor: ShowQualityMonitor,
    #[serde(flatten)]
    pub follow_remote_cursor: FollowRemoteCursor,
    #[serde(flatten)]
    pub follow_remote_window: FollowRemoteWindow,
    #[serde(
        default = "PeerConfig::default_keyboard_mode",
        deserialize_with = "PeerConfig::deserialize_keyboard_mode",
        skip_serializing_if = "String::is_empty"
    )]
    pub keyboard_mode: String,
    #[serde(flatten)]
    pub view_only: ViewOnly,
    #[serde(flatten)]
    pub show_my_cursor: ShowMyCursor,
    #[serde(flatten)]
    pub sync_init_clipboard: SyncInitClipboard,
    // Mouse wheel or touchpad scroll mode
    #[serde(
        default = "PeerConfig::default_reverse_mouse_wheel",
        deserialize_with = "PeerConfig::deserialize_reverse_mouse_wheel",
        skip_serializing_if = "String::is_empty"
    )]
    pub reverse_mouse_wheel: String,
    #[serde(
        default = "PeerConfig::default_displays_as_individual_windows",
        deserialize_with = "PeerConfig::deserialize_displays_as_individual_windows",
        skip_serializing_if = "String::is_empty"
    )]
    pub displays_as_individual_windows: String,
    #[serde(
        default = "PeerConfig::default_use_all_my_displays_for_the_remote_session",
        deserialize_with = "PeerConfig::deserialize_use_all_my_displays_for_the_remote_session",
        skip_serializing_if = "String::is_empty"
    )]
    pub use_all_my_displays_for_the_remote_session: String,
    #[serde(
        rename = "trackpad-speed",
        default = "PeerConfig::default_trackpad_speed",
        deserialize_with = "PeerConfig::deserialize_trackpad_speed"
    )]
    pub trackpad_speed: i32,

    #[serde(
        default,
        deserialize_with = "deserialize_hashmap_resolutions",
        skip_serializing_if = "HashMap::is_empty"
    )]
    pub custom_resolutions: HashMap<String, Resolution>,

    // The other scalar value must before this
    #[serde(
        default,
        deserialize_with = "deserialize_hashmap_string_string",
        skip_serializing_if = "HashMap::is_empty"
    )]
    pub options: HashMap<String, String>, // not use delete to represent default values
    // Various data for flutter ui
    #[serde(default, deserialize_with = "deserialize_hashmap_string_string")]
    pub ui_flutter: HashMap<String, String>,
    #[serde(default)]
    pub info: PeerInfoSerde,
    #[serde(default)]
    pub transfer: TransferSerde,
}

impl Default for PeerConfig {
    fn default() -> Self {
        Self {
            password: Default::default(),
            size: Default::default(),
            size_ft: Default::default(),
            size_pf: Default::default(),
            view_style: Self::default_view_style(),
            scroll_style: Self::default_scroll_style(),
            edge_scroll_edge_thickness: Self::default_edge_scroll_edge_thickness(),
            image_quality: Self::default_image_quality(),
            custom_image_quality: Self::default_custom_image_quality(),
            show_remote_cursor: Default::default(),
            lock_after_session_end: Default::default(),
            terminal_persistent: Default::default(),
            privacy_mode: Default::default(),
            allow_swap_key: Default::default(),
            port_forwards: Default::default(),
            direct_failures: Default::default(),
            disable_audio: Default::default(),
            disable_clipboard: Default::default(),
            enable_file_copy_paste: Default::default(),
            show_quality_monitor: Default::default(),
            follow_remote_cursor: Default::default(),
            follow_remote_window: Default::default(),
            keyboard_mode: Self::default_keyboard_mode(),
            view_only: Default::default(),
            show_my_cursor: Default::default(),
            reverse_mouse_wheel: Self::default_reverse_mouse_wheel(),
            displays_as_individual_windows: Self::default_displays_as_individual_windows(),
            use_all_my_displays_for_the_remote_session:
                Self::default_use_all_my_displays_for_the_remote_session(),
            trackpad_speed: Self::default_trackpad_speed(),
            custom_resolutions: Default::default(),
            options: Self::default_options(),
            ui_flutter: Default::default(),
            info: Default::default(),
            transfer: Default::default(),
            sync_init_clipboard: Default::default(),
        }
    }
}

#[derive(Debug, PartialEq, Default, Serialize, Deserialize, Clone)]
pub struct PeerInfoSerde {
    #[serde(default, deserialize_with = "deserialize_string")]
    pub username: String,
    #[serde(default, deserialize_with = "deserialize_string")]
    pub hostname: String,
    #[serde(default, deserialize_with = "deserialize_string")]
    pub platform: String,
}

#[derive(Debug, Default, Serialize, Deserialize, Clone, PartialEq)]
pub struct TransferSerde {
    #[serde(default, deserialize_with = "deserialize_vec_string")]
    pub write_jobs: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_vec_string")]
    pub read_jobs: Vec<String>,
}

#[inline]
pub fn get_online_state() -> i64 {
    let state = *ONLINE.lock().unwrap().values().max().unwrap_or(&0);
    if state > 0 && !Config::get_key_confirmed() {
        -1
    } else {
        state
    }
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn patch(path: PathBuf) -> PathBuf {
    if let Some(_tmp) = path.to_str() {
        #[cfg(windows)]
        return _tmp
            .replace(
                "system32\\config\\systemprofile",
                "ServiceProfiles\\LocalService",
            )
            .into();
        #[cfg(target_os = "macos")]
        return _tmp.replace("Application Support", "Preferences").into();
        #[cfg(target_os = "linux")]
        {
            if _tmp == "/root" {
                if let Ok(user) = crate::platform::linux::run_cmds_trim_newline("whoami") {
                    if user != "root" {
                        let cmd = format!("getent passwd '{}' | awk -F':' '{{print $6}}'", user);
                        if let Ok(output) = crate::platform::linux::run_cmds_trim_newline(&cmd) {
                            return output.into();
                        }
                        return format!("/home/{user}").into();
                    }
                }
            }
        }
    }
    path
}

/// Carries the config of the app's old name over to its config folder
/// `dir` once per process, before anything reads it (config/app_rename.rs).
/// `renamed_from` gives the old name and its config folder for a renamed
/// app. Other threads that ask for the folder meanwhile wait.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn carry_over_renamed(
    dir: &Path,
    app_name: &str,
    renamed_from: impl FnOnce() -> Option<(&'static str, PathBuf)>,
) {
    static CARRIED: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());
    // Tests use the config folder of whoever runs them: a developer's own
    // config stays where it is
    if cfg!(test) || app_rename::old_app_name(app_name).is_none() {
        return;
    }
    let mut carried = CARRIED.lock().unwrap_or_else(|err| err.into_inner());
    if carried.iter().any(|done| done == dir) {
        drop(carried);
        service_dir::flush_notes();
        return;
    }
    carried.push(dir.to_owned());
    if let Some((old_name, old_dir)) = renamed_from() {
        match app_rename::carry_over(&old_dir, dir, old_name, app_name) {
            Ok(true) => service_dir::note(
                log::Level::Info,
                format!(
                    "Took the config of {old_name} from {} to {}",
                    old_dir.display(),
                    dir.display()
                ),
            ),
            Ok(false) => {}
            Err(err) => service_dir::note(
                log::Level::Error,
                format!(
                    "Could not take the config of {old_name} from {}: {err}",
                    old_dir.display()
                ),
            ),
        }
    }
    drop(carried);
    service_dir::flush_notes();
}

impl Config2 {
    fn load() -> Config2 {
        let mut config = Config::load_::<Config2>("2");
        let mut store = false;
        if let Some(mut socks) = config.socks {
            let (password, _, store2) =
                decrypt_str_or_original(&socks.password, PASSWORD_ENC_VERSION);
            socks.password = password;
            config.socks = Some(socks);
            store |= store2;
        }
        let (unlock_pin, _, store2) =
            decrypt_str_or_original(&config.unlock_pin, PASSWORD_ENC_VERSION);
        config.unlock_pin = unlock_pin;
        store |= store2;
        if !Config::holds_secrets() || Config::secrets_in_memory() {
            // A copy an older version stored stays in the file until the
            // holder took it, the unlock PIN too: the holder checks it
            // (neodeskapp/neodesk#439, #680)
            remove_secret_options(&mut config.options);
            config.unlock_pin.clear();
        }
        if store {
            config.store();
        }
        config
    }

    pub fn file() -> PathBuf {
        Config::file_("2")
    }

    fn store(&self) {
        let _turn = SettingsTurn::take(&Self::file());
        let mut config = self.clone();
        let stored = Config::load_::<Config2>("2");
        if let Some(mut socks) = config.socks {
            let stored_password = stored
                .socks
                .as_ref()
                .map(|socks| socks.password.as_str())
                .unwrap_or_default();
            socks.password =
                keep_encrypted_storage_if_plaintext_unchanged(&socks.password, stored_password);
            config.socks = Some(socks);
        }
        let holder = Config::holds_secrets() && !Config::secrets_in_memory();
        if !holder {
            // A process that does not hold the secrets stores no unlock PIN;
            // a copy an older version stored stays as it is
            // (neodeskapp/neodesk#680)
            config.unlock_pin = stored.unlock_pin.clone();
            // The file's secret options stay as they are (L442)
            keep_secret_options(&mut config.options, &stored.options);
        } else {
            config.unlock_pin = keep_encrypted_storage_if_plaintext_unchanged(
                &config.unlock_pin,
                &stored.unlock_pin,
            );
        }
        if !Config::holds_secrets() && !Config::secrets_in_memory() {
            // A process that holds no secrets (the person's window) shares this
            // file with the session host, which owns the trusted list. The
            // window keeps the file's list and the later floor, so changing a
            // setting can't drop a trust the session host added or bring a
            // removed one back (#1298).
            config.trusted_devices = stored.trusted_devices.clone();
            config.trusted_floor =
                Self::merge_trusted_floor(config.trusted_floor, stored.trusted_floor);
        }
        Config::store_(&config, "2");
    }

    pub fn get() -> Config2 {
        return CONFIG2.read().unwrap().clone();
    }

    pub fn set(cfg: Config2) -> bool {
        Self::set_locked(&mut CONFIG2.write().unwrap(), cfg)
    }

    /// [`Config2::set`] with the lock already taken.
    fn set_locked(current: &mut Config2, mut cfg: Config2) -> bool {
        if !Config::holds_secrets() {
            remove_secret_options(&mut cfg.options);
            cfg.unlock_pin.clear();
        }
        if *current == cfg {
            return false;
        }
        // Drop the trusted-devices read cache when the list or the floor
        // changes, so the next read comes from the new config (#1298).
        if current.trusted_devices != cfg.trusted_devices
            || current.trusted_floor != cfg.trusted_floor
        {
            TRUSTED_DEVICES.write().unwrap().1 = false;
        }
        *current = cfg;
        current.store();
        true
    }

    /// This process's config2 for another process of the client, without the
    /// secret options and the unlock PIN: they never leave the process that
    /// holds them over IPC (L442). The holder checks a PIN itself, so a
    /// process that reads the PIN can't unlock the settings with it
    /// (neodeskapp/neodesk#439).
    pub fn get_for_other_process() -> Config2 {
        let mut config = Self::get();
        remove_secret_options(&mut config.options);
        remove_host_options(&mut config.options);
        config.unlock_pin.clear();
        config
    }

    /// Takes a config2 another process of the client sent and keeps this
    /// process's secret options and unlock PIN, whatever the config2 sent
    /// carries (L442).
    pub fn set_from_other_process(mut cfg: Config2) -> bool {
        // One write lock from reading what this process keeps to storing, so
        // a change this process makes meanwhile is neither lost nor undone
        let mut own = CONFIG2.write().unwrap();
        keep_secret_options(&mut cfg.options, &own.options);
        keep_host_options(&mut cfg.options, &own.options);
        cfg.unlock_pin = own.unlock_pin.clone();
        // The trusted-devices list never crosses between processes: each keeps
        // its own, so no process can plant a trust in another's. Only the floor
        // is shared, always the later of the two, so a password change on
        // either side ends the trusts on both (#1298).
        cfg.trusted_devices = own.trusted_devices.clone();
        cfg.trusted_floor = Self::merge_trusted_floor(own.trusted_floor, cfg.trusted_floor);
        Self::set_locked(&mut own, cfg)
    }

    /// Takes a config2 another process sent, keeping this process's own
    /// trusted devices and taking the later of the two floors: the list is
    /// each process's own and never crosses, only the floor does (#1298).
    pub fn set_from_user_server(mut cfg: Config2) -> bool {
        let mut own = CONFIG2.write().unwrap();
        cfg.trusted_devices = own.trusted_devices.clone();
        cfg.trusted_floor = Self::merge_trusted_floor(own.trusted_floor, cfg.trusted_floor);
        Self::set_locked(&mut own, cfg)
    }

    /// The floor the two sides of a sync settle on. A value later than now is
    /// a clock out of step and does not take part, so it can't block new
    /// trusts across syncs; the larger of the rest counts. When both are in
    /// the future it is now - 1, so a trust given now still counts (#1298).
    fn merge_trusted_floor(a: i64, b: i64) -> i64 {
        let now = crate::get_time();
        match (a <= now, b <= now) {
            (true, true) => a.max(b),
            (true, false) => a,
            (false, true) => b,
            (false, false) => now - 1,
        }
    }
}

/// Keep the profile's timestamp so sanitizing a backup does not make
/// it newer than the active profile in the app rename migration.
fn strip_profile_file<T>(path: PathBuf, strip: impl FnOnce(&mut T) -> bool) -> bool
where
    T: serde::Serialize + serde::de::DeserializeOwned + Default + std::fmt::Debug,
{
    let Ok(meta) = fs::symlink_metadata(&path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    let _turn = SettingsTurn::take(&path);
    let mut stored = load_path::<T>(path.clone());
    if !strip(&mut stored) {
        return false;
    }
    if let Err(err) = store_path(path.clone(), stored) {
        log::error!(
            "Failed to remove legacy device secrets from '{}': {err}",
            path.display()
        );
        return false;
    }
    if let Err(err) = filetime::set_file_mtime(
        &path,
        filetime::FileTime::from_last_modification_time(&meta),
    ) {
        log::warn!(
            "Failed to retain the timestamp of '{}': {err}",
            path.display()
        );
    }
    true
}

fn keep_encrypted_storage_if_plaintext_unchanged(plain: &str, stored: &str) -> String {
    let (stored_plain, encrypted, _) = decrypt_str_or_original(stored, PASSWORD_ENC_VERSION);
    if encrypted && stored_plain == plain {
        return stored.to_owned();
    }
    encrypt_str_or_original(plain, PASSWORD_ENC_VERSION, ENCRYPT_MAX_LEN)
}

pub fn load_path<T: serde::Serialize + serde::de::DeserializeOwned + Default + std::fmt::Debug>(
    file: PathBuf,
) -> T {
    let cfg = match confy::load_path(&file) {
        Ok(config) => config,
        Err(err) => {
            if let confy::ConfyError::GeneralLoadError(err) = &err {
                if err.kind() == std::io::ErrorKind::NotFound {
                    return T::default();
                }
            }
            log::error!("Failed to load config '{}': {}", file.display(), err);
            T::default()
        }
    };
    cfg
}

/// This process's turn to change a settings file. Several processes of a
/// client keep the same one: the service, a join, the command line. Each
/// takes over what another stored and writes the whole file, and what one
/// writes between those two steps of another would be lost, such as the key
/// of a computer that joins while its service starts.
///
/// The lock is on the folder, so it leaves no file behind, and it ends with
/// the process. It is held for milliseconds, on a busy computer longer. Nobody
/// waits for it for ever: a process that hangs must not stop the others.
#[cfg(all(unix, not(any(target_os = "android", target_os = "ios"))))]
pub struct SettingsTurn {
    _folder: Option<fs::File>,
    outermost: bool,
}

#[cfg(all(unix, not(any(target_os = "android", target_os = "ios"))))]
thread_local! {
    static HAS_SETTINGS_TURN: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(all(unix, not(any(target_os = "android", target_os = "ios"))))]
impl SettingsTurn {
    const LONGEST_WAIT: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 5 });

    /// Waits for the turn to change `file`, a settings file of this client.
    /// It ends when the answer is dropped.
    pub fn take(file: &Path) -> Self {
        // Storing can ask for the key, which takes a turn itself
        let outermost = !HAS_SETTINGS_TURN.with(|has| has.replace(true));
        Self {
            _folder: if outermost { Self::lock(file) } else { None },
            outermost,
        }
    }

    fn lock(file: &Path) -> Option<fs::File> {
        use std::os::unix::io::AsRawFd;
        let folder = file.parent()?;
        if !folder.exists() {
            create_folders_for(folder, owner_to_keep(file)).ok()?;
        }
        let folder = fs::File::open(folder).ok()?;
        let begin = Instant::now();
        loop {
            if unsafe { libc::flock(folder.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
                return Some(folder);
            }
            let err = std::io::Error::last_os_error();
            if err.kind() != std::io::ErrorKind::WouldBlock || begin.elapsed() >= Self::LONGEST_WAIT
            {
                log::warn!("Stores the settings without waiting for other processes: {err}");
                return None;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
    }
}

#[cfg(all(unix, not(any(target_os = "android", target_os = "ios"))))]
impl Drop for SettingsTurn {
    fn drop(&mut self) {
        if self.outermost {
            HAS_SETTINGS_TURN.with(|has| has.set(false));
        }
    }
}

/// Windows and the mobile apps have one process that stores the secrets.
#[cfg(not(all(unix, not(any(target_os = "android", target_os = "ios")))))]
pub struct SettingsTurn;

#[cfg(not(all(unix, not(any(target_os = "android", target_os = "ios")))))]
impl SettingsTurn {
    pub fn take(_file: &Path) -> Self {
        Self
    }
}

#[inline]
pub fn store_path<T: serde::Serialize>(path: PathBuf, cfg: T) -> crate::ResultType<()> {
    #[cfg(not(windows))]
    {
        use std::os::unix::fs::PermissionsExt;
        let owner = owner_to_keep(&path);
        if let Some(dir) = path.parent() {
            create_folders_for(dir, owner)?;
        }
        confy::store_path_perms(&path, cfg, fs::Permissions::from_mode(0o600))?;
        if let Some((uid, gid)) = owner {
            give_created(&path, false, uid, gid)?;
        }
        Ok(())
    }
    #[cfg(windows)]
    {
        Ok(confy::store_path(path, cfg)?)
    }
}

/// The owner a settings file keeps when root stores it. `sudo neodesk
/// --option ...` keeps the person's HOME on macOS, so root stores the
/// person's files; written anew they would be root's with mode 0600, which
/// the person's own processes can't read: they start with empty settings
/// and hand those to the service. The file's owner, or for a new file the
/// owner of the nearest folder above it that exists; None when this
/// process is not root or that is root's.
#[cfg(not(windows))]
pub(crate) fn owner_to_keep(path: &Path) -> Option<(u32, u32)> {
    let euid = unsafe { libc::geteuid() } as u32;
    kept_owner(euid, existing_owner(path))
}

/// See [`owner_to_keep`]: `owner` is (uid, gid) of the file or its folder.
#[cfg(not(windows))]
fn kept_owner(euid: u32, owner: Option<(u32, u32)>) -> Option<(u32, u32)> {
    owner.filter(|(uid, _)| euid == 0 && *uid != 0)
}

/// (uid, gid) of `path`, or of the nearest folder above it that exists.
/// A link counts as what it points to, so a person gets folders only
/// inside one that is theirs already.
#[cfg(not(windows))]
fn existing_owner(path: &Path) -> Option<(u32, u32)> {
    use std::os::unix::fs::MetadataExt;
    path.ancestors()
        .find_map(|at| fs::metadata(at).ok())
        .map(|meta| (meta.uid(), meta.gid()))
}

/// Creates `dir` and the folders above it that are missing. With `owner`
/// (see [`owner_to_keep`]) each folder it creates is that person's: a
/// root process with the person's HOME (`sudo` on macOS) that stores
/// their settings first made the app's folder root's, and the person's
/// own processes could neither read their settings nor write anything
/// there (neodeskapp/neodesk#846).
#[cfg(not(windows))]
pub fn create_folders_for(dir: &Path, owner: Option<(u32, u32)>) -> std::io::Result<()> {
    create_folders_with(dir, owner, |folder, uid, gid| give_created(folder, true, uid, gid))
}

/// Gives what this process just created at `path` to (uid, gid). It opens
/// the path itself, never what a link points to, and changes the owner of
/// what it opened: the person owns the folder around it and can put
/// something else under the name between the creation and this call. A
/// folder must be a folder, and a file must be the only name of its
/// content, so a hard link to someone else's file is refused instead of
/// handed over.
#[cfg(not(windows))]
fn give_created(path: &Path, folder: bool, uid: u32, gid: u32) -> std::io::Result<()> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let mut flags = libc::O_NOFOLLOW | libc::O_CLOEXEC;
    if folder {
        flags |= libc::O_DIRECTORY;
    }
    let opened = fs::OpenOptions::new()
        .read(true)
        .custom_flags(flags)
        .open(path)?;
    let meta = opened.metadata()?;
    let created = if folder {
        meta.is_dir()
    } else {
        meta.is_file() && meta.nlink() == 1
    };
    if !created {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{} is not what was just created there", path.display()),
        ));
    }
    std::os::unix::fs::fchown(&opened, Some(uid), Some(gid))
}

#[cfg(not(windows))]
fn create_folders_with(
    dir: &Path,
    owner: Option<(u32, u32)>,
    chown: impl Fn(&Path, u32, u32) -> std::io::Result<()>,
) -> std::io::Result<()> {
    let Some((uid, gid)) = owner else {
        return fs::create_dir_all(dir);
    };
    let missing: Vec<&Path> = dir.ancestors().take_while(|at| !at.exists()).collect();
    for folder in missing.into_iter().rev() {
        match fs::create_dir(folder) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        }
        // Only inside a folder of that person: what it points to may have
        // changed since `owner` was read
        let parent_owner = folder.parent().and_then(existing_owner);
        if parent_owner.map(|(owner_uid, _)| owner_uid) == Some(uid) {
            chown(folder, uid, gid)?;
        }
    }
    Ok(())
}

/// The ID stock RustDesk derives from a MAC address.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn stock_id_from_mac(mac: &[u8; 6]) -> u32 {
    let mut id = 0u32;
    for x in &mac[2..] {
        id = (id << 8) | (*x as u32);
    }
    id & 0x1FFFFFFF
}

/// NeoDesk's ID for a MAC address. It stays bound to the computer, so a
/// reinstall keeps it, and flips bits of stock RustDesk's, so a stock
/// RustDesk on the same computer never has the same ID and both can run.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn neodesk_id_from_mac(mac: &[u8; 6]) -> u32 {
    const NEODESK_ID_BITS: u32 = 0x0E0D_E5C0;
    stock_id_from_mac(mac) ^ NEODESK_ID_BITS
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn moved_stock_id_for_mac(id: &str, mac: &[u8; 6]) -> Option<String> {
    (id == stock_id_from_mac(mac).to_string()).then(|| neodesk_id_from_mac(mac).to_string())
}

impl Config {
    fn load_<T: serde::Serialize + serde::de::DeserializeOwned + Default + std::fmt::Debug>(
        suffix: &str,
    ) -> T {
        let file = Self::file_(suffix);
        load_path(file)
    }

    fn store_<T: serde::Serialize>(config: &T, suffix: &str) {
        let file = Self::file_(suffix);
        if let Err(err) = store_path(file, config) {
            log::error!("Failed to store {suffix} config: {err}");
        }
    }

    fn load() -> Config {
        let mut config = Config::load_::<Config>("");
        if !Self::holds_secrets() || Self::secrets_in_memory() {
            // Copies an older version stored stay in the file until migration
            config.key_pair = Default::default();
            config.packet_key.clear();
            config.password.clear();
        }
        let mut store = false;
        if let Err(err) = Self::validate_or_decrypt_permanent_password_storage(&mut config) {
            log::error!("Failed to validate or decrypt permanent password storage: {err}");
        }
        let mut id_valid = false;
        let (id, encrypted, store2) = decrypt_str_or_original(&config.enc_id, PASSWORD_ENC_VERSION);
        if encrypted {
            config.id = id;
            id_valid = true;
            store |= store2;
        } else if
        // Comment out for forward compatible
        // crate::get_modified_time(&Self::file_(""))
        // .checked_sub(std::time::Duration::from_secs(30)) // allow modification during installation
        // .unwrap_or_else(crate::get_exe_time)
        // < crate::get_exe_time()
        // &&
        !config.id.is_empty()
            && config.enc_id.is_empty()
            && !decrypt_str_or_original(&config.id, PASSWORD_ENC_VERSION).1
        {
            id_valid = true;
            store = true;
        }
        if !id_valid {
            log::warn!("ID is invalid, generating new one");
            for _ in 0..3 {
                if let Some(id) = Config::gen_id() {
                    config.id = id;
                    store = true;
                    break;
                } else {
                    log::error!("Failed to generate new id");
                }
            }
        } else if let Some(id) = Config::moved_stock_id(&config.id) {
            log::info!(
                "ID {} is stock RustDesk's on this computer, NeoDesk takes {}",
                config.id,
                id
            );
            config.id = id;
            store = true;
        }
        if store {
            config.store();
        }
        config
    }

    fn validate_or_decrypt_permanent_password_storage(config: &mut Config) -> Result<()> {
        if config.password.is_empty() {
            return Ok(());
        }

        if config.password.starts_with(PASSWORD_ENC_VERSION) {
            let (plain, decrypted, should_store) =
                decrypt_str_or_original(&config.password, PASSWORD_ENC_VERSION);
            if decrypted {
                config.password = plain;
                return Ok(());
            }
            if !should_store {
                return Err(anyhow!("Invalid permanent password encrypted hash storage"));
            }
            return Ok(());
        }

        let (decrypted_storage, decrypted, _) =
            decrypt_permanent_password_str_or_original(&config.password);
        if decrypted {
            Self::ensure_permanent_password_hash_salt(config)?;
            if decode_permanent_password_h1_from_hashed_storage(&decrypted_storage).is_some() {
                return Ok(());
            }
            return Err(anyhow!("Invalid permanent password encrypted hash storage"));
        }

        Ok(())
    }

    fn ensure_permanent_password_hash_salt(config: &Config) -> Result<()> {
        if config.salt.is_empty() {
            return Err(anyhow!(
                "Permanent password hash storage requires a non-empty salt"
            ));
        }
        Ok(())
    }

    fn ensure_permanent_password_salt(config: &mut Config) {
        if config.salt.is_empty() {
            config.salt = Config::get_auto_password(DEFAULT_SALT_LEN);
        }
    }

    fn prepare_config_for_store(config: &mut Config) {
        match Self::validate_or_decrypt_permanent_password_storage(config) {
            Ok(_) => {}
            Err(err) => {
                // This path is for unrecoverable permanent-password storage, such as
                // hashed storage without its salt. Keep unrelated config writes working,
                // but handle future transient migration errors separately.
                log::error!(
                    "Clearing invalid permanent password storage before storing config: {err}"
                );
                config.password.clear();
                config.salt.clear();
            }
        }
    }

    fn store(&self) {
        let _turn = SettingsTurn::take(&Self::file());
        let mut config = self.clone();
        if Self::holds_secrets() && !Self::secrets_in_memory() {
            Self::prepare_config_for_store(&mut config);
            if config.key_pair.0.is_empty() {
                // Another process of this client (a join run as `--join`) can
                // have written the device's key pair after this process loaded
                // its config. A config without a key pair must not write it away.
                config.key_pair = Config::load_::<Config>("").key_pair;
            }
            if config.packet_key.is_empty() {
                config.packet_key = Config::load_::<Config>("").packet_key;
            }
            if !config.password.is_empty()
                && decode_permanent_password_h1_from_storage(&config.password).is_none()
            {
                let stored = Config::load_::<Config>("");
                config.password = keep_encrypted_storage_if_plaintext_unchanged(
                    &config.password,
                    &stored.password,
                );
            }
        } else {
            // This process never writes a secret: the key pair and the
            // stored permanent password in the file stay as they are, with
            // the password's salt (L442)
            let stored = Config::load_::<Config>("");
            config.key_pair = stored.key_pair;
            config.packet_key = stored.packet_key;
            config.password = stored.password;
            config.salt = stored.salt;
        }
        let (stored_id, encrypted, _) =
            decrypt_str_or_original(&config.enc_id, PASSWORD_ENC_VERSION);
        if !encrypted || stored_id != config.id {
            config.enc_id =
                encrypt_str_or_original(&config.id, PASSWORD_ENC_VERSION, ENCRYPT_MAX_LEN);
        }
        config.id = "".to_owned();
        Config::store_(&config, "");
    }

    pub fn file() -> PathBuf {
        Self::file_("")
    }

    /// `--import-config`: an install, run as the service, takes the config
    /// of the profile at `path` (and its config2 next to it), the one a
    /// portable run used. A service that holds a key pair already (an update,
    /// or an install over the folder an uninstall kept) keeps its whole
    /// config: its ID, key pair, permanent password, 2FA secret and settings
    /// stay, and the server keeps knowing the device (L488). Only a service
    /// without a key pair takes the profile's, where the profile's file is
    /// newer than the service's and older than this program.
    pub fn import_profile(path: &Path) -> ProfileImport {
        let path2 = PathBuf::from(path.to_string_lossy().replace(".toml", "2.toml"));
        let config: Config = load_path(path.to_path_buf());
        if config.is_empty() {
            return ProfileImport::Empty;
        }
        let _turn = SettingsTurn::take(&Config::file());
        if !Config::load_::<Config>("").key_pair.0.is_empty() {
            return ProfileImport::KeptServiceConfig;
        }
        let modified = crate::get_modified_time(path);
        let config = modified > crate::get_modified_time(&Config::file())
            && modified < crate::get_exe_time()
            && store_path(Config::file(), config).is_ok();
        let mut config2: Config2 = load_path(path2.clone());
        // The service's own record of the display settings stays: the
        // profile's never comes in (HOST_OPTIONS)
        keep_host_options(
            &mut config2.options,
            &Config::load_::<Config2>("2").options,
        );
        let config2 = crate::get_modified_time(&path2) > crate::get_modified_time(&Config2::file())
            && store_path(Config2::file(), config2).is_ok();
        ProfileImport::Imported { config, config2 }
    }

    fn file_(suffix: &str) -> PathBuf {
        let name = format!("{}{}", *APP_NAME.read().unwrap(), suffix);
        Config::with_extension(Self::path(name))
    }

    pub fn is_empty(&self) -> bool {
        (self.id.is_empty() && self.enc_id.is_empty()) || self.key_pair.0.is_empty()
    }

    /// Get the user's home directory for configuration purposes.
    ///
    /// # Security Note
    /// This function uses `dirs_next::home_dir()` which reads the `$HOME` environment
    /// variable on Unix systems. This is acceptable for user-space operations (config
    /// file storage, logging) where the user may intentionally redirect their home
    /// directory.
    ///
    /// **DO NOT use this function in privileged contexts** (e.g., code executed via
    /// `gtk_sudo` or system services running as root). For privileged operations on
    /// Linux, use `crate::platform::linux::get_home_dir_trusted()` which bypasses
    /// the `$HOME` environment variable and queries the system password database
    /// directly via `getpwuid`.
    ///
    /// Using `$HOME` in privileged contexts creates a confused-deputy vulnerability
    /// where an attacker can manipulate the environment variable to inject malicious
    /// paths into privileged operations.
    pub fn get_home() -> PathBuf {
        #[cfg(any(target_os = "android", target_os = "ios"))]
        return PathBuf::from(APP_HOME_DIR.read().unwrap().as_str());
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        {
            if let Some(path) = dirs_next::home_dir() {
                patch(path)
            } else if let Ok(path) = std::env::current_dir() {
                path
            } else {
                std::env::temp_dir()
            }
        }
    }

    pub fn path<P: AsRef<Path>>(p: P) -> PathBuf {
        #[cfg(any(target_os = "android", target_os = "ios"))]
        {
            let mut path: PathBuf = APP_DIR.read().unwrap().clone().into();
            path.push(p);
            return path;
        }
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        {
            #[cfg(not(target_os = "macos"))]
            let org = "".to_owned();
            #[cfg(target_os = "macos")]
            let org = ORG.read().unwrap().clone();
            let app_name = APP_NAME.read().unwrap().clone();
            // The old name's config folder, for an app that was renamed
            let renamed_from = || {
                let old_name = app_rename::old_app_name(&app_name)?;
                let project = directories_next::ProjectDirs::from("", &org, old_name)?;
                Some((old_name, patch(project.config_dir().to_path_buf())))
            };
            // /var/root for root
            if let Some(project) = directories_next::ProjectDirs::from("", &org, &app_name) {
                // The Windows service keeps its config in a folder of its own (L442)
                #[cfg(windows)]
                if service_dir::is_system_profile(project.config_dir()) {
                    let mut path = service_dir::config_dir(
                        &app_name,
                        patch(project.config_dir().to_path_buf()),
                        renamed_from(),
                    );
                    path.push(p);
                    return path;
                }
                let mut path = patch(project.config_dir().to_path_buf());
                carry_over_renamed(&path, &app_name, renamed_from);
                path.push(p);
                return path;
            }
            "".into()
        }
    }

    /// Get the log directory path.
    ///
    /// # Security Note
    /// On macOS, this function uses `dirs_next::home_dir()` which reads the `$HOME`
    /// environment variable. On Linux/Android, it uses `Self::get_home()`.
    /// See [`Self::get_home()`] for security considerations regarding `$HOME` usage.
    #[allow(unreachable_code)]
    pub fn log_path() -> PathBuf {
        #[cfg(target_os = "macos")]
        {
            if let Some(path) = dirs_next::home_dir().as_mut() {
                path.push(format!("Library/Logs/{}", *APP_NAME.read().unwrap()));
                return path.clone();
            }
        }
        #[cfg(target_os = "linux")]
        {
            let mut path = Self::get_home();
            path.push(format!(".local/share/logs/{}", *APP_NAME.read().unwrap()));
            std::fs::create_dir_all(&path).ok();
            return path;
        }
        #[cfg(target_os = "android")]
        {
            let mut path = Self::get_home();
            path.push(format!("{}/Logs", *APP_NAME.read().unwrap()));
            std::fs::create_dir_all(&path).ok();
            return path;
        }
        if let Some(path) = Self::path("").parent() {
            let mut path: PathBuf = path.into();
            path.push("log");
            return path;
        }
        "".into()
    }

    pub fn ipc_path(postfix: &str) -> String {
        #[cfg(windows)]
        {
            // \\ServerName\pipe\PipeName
            // where ServerName is either the name of a remote computer or a period, to specify the local computer.
            // https://docs.microsoft.com/en-us/windows/win32/ipc/pipe-names
            // Use EXE_NAME (no spaces) — APP_NAME may be a multi-word display name.
            format!(
                "\\\\.\\pipe\\{}\\query{}",
                EXE_NAME,
                postfix
            )
        }
        #[cfg(not(windows))]
        {
            #[cfg(target_os = "android")]
            use std::os::unix::fs::PermissionsExt;
            #[cfg(target_os = "android")]
            let mut path: PathBuf =
                format!("{}/{}", *APP_DIR.read().unwrap(), EXE_NAME).into();
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            let mut path: PathBuf = {
                let uid = unsafe { libc::geteuid() as u32 };
                ipc_parent_dir_for_uid(uid, postfix).into()
            };
            #[cfg(not(any(target_os = "android", target_os = "linux", target_os = "macos")))]
            let mut path: PathBuf = format!("/tmp/{}", EXE_NAME).into();
            // Android stores IPC sockets under app-controlled directories. Create the IPC parent
            // dir and enforce the expected mode here. On other Unix platforms, `ipc_path()` is
            // intentionally side-effect free (no mkdir/chmod); callers should enforce directory and
            // socket permissions at the IPC server boundary.
            #[cfg(target_os = "android")]
            {
                fs::create_dir_all(&path).ok();
                let path_mode = if is_service_ipc_postfix(postfix) {
                    0o0711
                } else {
                    0o0700
                };
                fs::set_permissions(&path, fs::Permissions::from_mode(path_mode)).ok();
            }
            path.push(format!("ipc{postfix}"));
            path.to_str().unwrap_or("").to_owned()
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub fn ipc_path_for_uid(uid: u32, postfix: &str) -> String {
        let parent = ipc_parent_dir_for_uid(uid, postfix);
        format!("{parent}/ipc{postfix}")
    }

    pub fn icon_path() -> PathBuf {
        let mut path = Self::path("icons");
        if fs::create_dir_all(&path).is_err() {
            path = std::env::temp_dir();
        }
        path
    }

    #[inline]
    pub fn get_any_listen_addr(is_ipv4: bool) -> SocketAddr {
        if is_ipv4 {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        } else {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
        }
    }

    pub fn get_rendezvous_server() -> String {
        let mut rendezvous_server = EXE_RENDEZVOUS_SERVER.read().unwrap().clone();
        if rendezvous_server.is_empty() {
            rendezvous_server = Self::get_option("custom-rendezvous-server");
        }
        if rendezvous_server.is_empty() {
            rendezvous_server = PROD_RENDEZVOUS_SERVER.read().unwrap().clone();
        }
        if rendezvous_server.is_empty() {
            rendezvous_server = CONFIG2.read().unwrap().rendezvous_server.clone();
        }
        if rendezvous_server.is_empty() {
            rendezvous_server = Self::get_rendezvous_servers()
                .drain(..)
                .next()
                .unwrap_or_default();
        }
        if !rendezvous_server.is_empty() && !rendezvous_server.contains(':') {
            rendezvous_server = format!("{rendezvous_server}:{RENDEZVOUS_PORT}");
        }
        rendezvous_server
    }

    pub fn get_rendezvous_servers() -> Vec<String> {
        let s = EXE_RENDEZVOUS_SERVER.read().unwrap().clone();
        if !s.is_empty() {
            return vec![s];
        }
        let s = Self::get_option("custom-rendezvous-server");
        if !s.is_empty() {
            return vec![s];
        }
        let s = PROD_RENDEZVOUS_SERVER.read().unwrap().clone();
        if !s.is_empty() {
            return vec![s];
        }
        return RENDEZVOUS_SERVERS.iter().map(|x| x.to_string()).collect();
    }

    pub fn reset_online() {
        *ONLINE.lock().unwrap() = Default::default();
    }

    pub fn update_latency(host: &str, latency: i64) {
        ONLINE.lock().unwrap().insert(host.to_owned(), latency);
        let mut host = "".to_owned();
        let mut delay = i64::MAX;
        for (tmp_host, tmp_delay) in ONLINE.lock().unwrap().iter() {
            if tmp_delay > &0 && tmp_delay < &delay {
                delay = *tmp_delay;
                host = tmp_host.to_string();
            }
        }
        if !host.is_empty() {
            let mut config = CONFIG2.write().unwrap();
            if host != config.rendezvous_server {
                log::debug!("Update rendezvous_server in config to {}", host);
                log::debug!("{:?}", *ONLINE.lock().unwrap());
                config.rendezvous_server = host;
                config.store();
            }
        }
    }

    pub fn set_id(id: &str) {
        let mut config = CONFIG.write().unwrap();
        if id == config.id {
            return;
        }
        config.id = id.into();
        config.store();
    }

    pub fn set_nat_type(nat_type: i32) {
        let mut config = CONFIG2.write().unwrap();
        if nat_type == config.nat_type {
            return;
        }
        config.nat_type = nat_type;
        config.store();
    }

    pub fn get_nat_type() -> i32 {
        CONFIG2.read().unwrap().nat_type
    }

    pub fn set_serial(serial: i32) {
        let mut config = CONFIG2.write().unwrap();
        if serial == config.serial {
            return;
        }
        config.serial = serial;
        config.store();
    }

    pub fn get_serial() -> i32 {
        std::cmp::max(CONFIG2.read().unwrap().serial, SERIAL)
    }

    #[cfg(any(target_os = "android", target_os = "ios"))]
    fn gen_id() -> Option<String> {
        Self::get_auto_id()
    }

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    fn gen_id() -> Option<String> {
        let hostname_as_id = BUILTIN_SETTINGS
            .read()
            .unwrap()
            .get(keys::OPTION_ALLOW_HOSTNAME_AS_ID)
            .map(|v| option2bool(keys::OPTION_ALLOW_HOSTNAME_AS_ID, v))
            .unwrap_or(false);
        if hostname_as_id {
            match whoami::fallible::hostname() {
                Ok(h) => Some(h.replace(" ", "-")),
                Err(e) => {
                    log::warn!("Failed to get hostname, \"{}\", fallback to auto id", e);
                    Self::get_auto_id()
                }
            }
        } else {
            Self::get_auto_id()
        }
    }

    fn get_auto_id() -> Option<String> {
        #[cfg(any(target_os = "android", target_os = "ios"))]
        {
            return Some(
                rand::thread_rng()
                    .gen_range(1_000_000_000..2_000_000_000)
                    .to_string(),
            );
        }

        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        {
            if let Ok(Some(ma)) = mac_address::get_mac_address() {
                let id = neodesk_id_from_mac(&ma.bytes());
                log::info!("Generated id {}", id);
                Some(id.to_string())
            } else {
                None
            }
        }
    }

    /// NeoDesk's ID for a stored `id` that is the one stock RustDesk derives
    /// on this computer, which 1.5.0-rc.4 and older took as their own.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    fn moved_stock_id(id: &str) -> Option<String> {
        let Ok(Some(ma)) = mac_address::get_mac_address() else {
            return None;
        };
        moved_stock_id_for_mac(id, &ma.bytes())
    }

    #[cfg(any(target_os = "android", target_os = "ios"))]
    fn moved_stock_id(_id: &str) -> Option<String> {
        None
    }

    pub fn get_auto_password(length: usize) -> String {
        Self::get_auto_password_with_chars(length, CHARS)
    }

    pub fn get_auto_numeric_password(length: usize) -> String {
        Self::get_auto_password_with_chars(length, NUM_CHARS)
    }

    fn get_auto_password_with_chars(length: usize, chars: &[char]) -> String {
        let mut rng = rand::thread_rng();
        (0..length)
            .map(|_| chars[rng.gen::<usize>() % chars.len()])
            .collect()
    }

    pub fn get_key_confirmed() -> bool {
        CONFIG.read().unwrap().key_confirmed
    }

    pub fn set_key_confirmed(v: bool) {
        let mut config = CONFIG.write().unwrap();
        if config.key_confirmed == v {
            return;
        }
        config.key_confirmed = v;
        if !v {
            config.keys_confirmed = Default::default();
        }
        config.store();
    }

    pub fn get_host_key_confirmed(host: &str) -> bool {
        matches!(CONFIG.read().unwrap().keys_confirmed.get(host), Some(true))
    }

    pub fn set_host_key_confirmed(host: &str, v: bool) {
        if Self::get_host_key_confirmed(host) == v {
            return;
        }
        let mut config = CONFIG.write().unwrap();
        config.keys_confirmed.insert(host.to_owned(), v);
        config.store();
    }

    pub fn get_key_pair() -> KeyPair {
        // lock here to make sure no gen_keypair more than once
        // no use of CONFIG directly here to ensure no recursive calling in Config::load because of password dec which calling this function
        if let Some(p) = KEY_PAIR.lock().unwrap().as_ref() {
            return p.clone();
        }
        if !Self::holds_secrets() || Self::secrets_in_memory() {
            // The installed desktop waits for the key from the root service.
            return Default::default();
        }
        // Before KEY_PAIR: who stores has the turn and can ask for the key.
        // Another process that needs the key of a new computer waits until
        // this one is in the file, and takes it from there.
        let _turn = SettingsTurn::take(&Self::file());
        let mut lock = KEY_PAIR.lock().unwrap();
        if let Some(p) = lock.as_ref() {
            return p.clone();
        }
        let mut config = Config::load_::<Config>("");
        if config.key_pair.0.is_empty() {
            log::info!("Generated new keypair for id: {}", config.id);
            let (pk, sk) = sign::gen_keypair();
            let key_pair = (sk.0.to_vec(), pk.0.into());
            config.key_pair = key_pair.clone();
            // No server has confirmed this key yet: register it instead
            // of sending heartbeats for the key the server holds.
            config.key_confirmed = false;
            config.keys_confirmed = Default::default();
            Config::store_(&config, "");
            std::thread::spawn(|| {
                let mut config = CONFIG.write().unwrap();
                config.key_pair = key_pair;
                config.key_confirmed = false;
                config.keys_confirmed = Default::default();
                config.store();
            });
        }
        *lock = Some(config.key_pair.clone());
        config.key_pair
    }

    pub fn get_cached_pk() -> Option<Vec<u8>> {
        KEY_PAIR.lock().unwrap().clone().map(|k| k.1)
    }

    /// Writes the log lines of the Windows service's config move that came
    /// before the logger ran (L487).
    #[cfg(windows)]
    pub fn flush_service_dir_notes() {
        service_dir::flush_notes();
    }

    /// Whether this process holds the device's secrets: its key pair, the
    /// stored permanent password and the secret options (the 2FA secret,
    /// [`SECRET_OPTIONS`]). True unless the client said otherwise with
    /// [`Config::set_holds_secrets`].
    pub fn holds_secrets() -> bool {
        SECRETS_HOLDER.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Sets whether this process holds the device's secrets (L442). Once the
    /// client is installed on Windows its service holds them, and the
    /// person's processes (the window, the connection manager) do not. A
    /// process that does not hold them never makes, loads or keeps one: its
    /// key pair is empty, or the holder's public key alone once it learned
    /// it ([`Config::set_holder_public_key`]), and it has no stored permanent
    /// password and no secret option. Storing its config keeps the secrets
    /// in its files as they are, so copies an older version wrote there stay
    /// until [`Config::remove_secrets_from_files`] takes them out.
    pub fn set_holds_secrets(holds: bool) {
        SECRETS_HOLDER.store(holds, std::sync::atomic::Ordering::SeqCst);
        // Loaded again: a holder's key or the public key alone
        *KEY_PAIR.lock().unwrap() = None;
        if !holds {
            let mut config = CONFIG.write().unwrap();
            config.key_pair = Default::default();
            config.packet_key.clear();
            config.password.clear();
            drop(config);
            let mut config2 = CONFIG2.write().unwrap();
            remove_secret_options(&mut config2.options);
            // The holder keeps the unlock PIN and checks it
            // (neodeskapp/neodesk#439); a copy an older version stored here
            // stays in the file until the holder took it (#680)
            config2.unlock_pin.clear();
        }
    }

    /// Set before the installed Unix host starts reading config. The
    /// caller must install a root service snapshot before accepting sessions.
    pub fn hold_service_secrets_in_memory() {
        MEMORY_SECRETS.store(true, std::sync::atomic::Ordering::SeqCst);
        *KEY_PAIR.lock().unwrap() = None;
        let mut config = CONFIG.write().unwrap();
        config.key_pair = Default::default();
        config.packet_key.clear();
        config.password.clear();
        drop(config);
        let mut config2 = CONFIG2.write().unwrap();
        remove_secret_options(&mut config2.options);
        config2.unlock_pin.clear();
    }

    pub fn secrets_in_memory() -> bool {
        MEMORY_SECRETS.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Install a snapshot received over the authenticated service connection.
    /// A missing or malformed key leaves the host waiting for the service.
    pub fn set_service_config(config: Config, mut config2: Config2) -> bool {
        if !Self::secrets_in_memory() || !is_ed25519_key_pair(&config.key_pair) {
            return false;
        }
        *KEY_PAIR.lock().unwrap() = Some(config.key_pair.clone());
        Self::set(config);
        // The trusted-devices list stays this process's own even at its start:
        // the service's list never replaces it. The floor is the later of the
        // own stored one, loaded here, and the service's (#1298).
        let stored = Self::load_::<Config2>("2");
        config2.trusted_devices = stored.trusted_devices;
        config2.trusted_floor =
            Config2::merge_trusted_floor(stored.trusted_floor, config2.trusted_floor);
        Config2::set(config2);
        true
    }

    /// Provide the session host only with an identity that can survive a
    /// restart of the service. First-start key generation also stores
    /// asynchronously, so ensure it is on disk before lending it out.
    pub fn get_service_config() -> Option<Config> {
        let key = Self::get_key_pair();
        if key.0.is_empty() {
            return None;
        }
        // The host gets it with the config; without one it still runs
        let _ = Self::packet_key();
        let mut config = CONFIG.write().unwrap();
        let stored = Self::load_::<Config>("");
        if stored.key_pair != key || config.key_pair != key {
            config.key_pair = key.clone();
            config.key_confirmed = false;
            config.keys_confirmed.clear();
            config.store();
            if Self::load_::<Config>("").key_pair != key {
                return None;
            }
        }
        Some(config.clone())
    }

    /// The hybrid key that saved sign-ins and device passwords for this
    /// device are sealed to. The process that holds the device's secrets makes
    /// it on first use and stores it next to the key pair; a host that has its
    /// secrets from the root service only gets it from there. None anywhere
    /// else.
    pub fn packet_key() -> Option<Arc<crate::hybrid::PrivateKey>> {
        if !Self::holds_secrets() {
            return None;
        }
        // Loaded first: loading may decrypt, which takes other locks
        let mut text = CONFIG.read().unwrap().packet_key.clone();
        let mut cached = PACKET_KEY.lock().unwrap();
        let mut read = |text: &str| -> Option<Arc<crate::hybrid::PrivateKey>> {
            if text.is_empty() {
                return None;
            }
            if let Some((_, key)) = cached.as_ref().filter(|(of, _)| of == text) {
                return Some(key.clone());
            }
            let stored = Zeroizing::new(base64::decode(text, base64::Variant::Original).ok()?);
            match crate::hybrid::PrivateKey::from_stored(&stored) {
                Ok(key) => {
                    let key = Arc::new(key);
                    *cached = Some((text.to_owned(), key.clone()));
                    Some(key)
                }
                Err(err) => {
                    log::warn!("The stored key for packets is not usable: {err}");
                    None
                }
            }
        };
        if let Some(key) = read(&text) {
            return Some(key);
        }
        if Self::secrets_in_memory() {
            return None;
        }
        // Another process of this client may have made one since
        let turn = SettingsTurn::take(&Self::file());
        let mut stored_config = Config::load_::<Config>("");
        text = stored_config.packet_key.clone();
        let key = match read(&text) {
            Some(key) => key,
            None => {
                let key = crate::hybrid::PrivateKey::generate()
                    .and_then(|key| Ok((base64::encode(key.to_stored()?, base64::Variant::Original), key)));
                match key {
                    Ok((stored, key)) => {
                        text = stored;
                        stored_config.packet_key = text.clone();
                        Config::store_(&stored_config, "");
                        read(&text).unwrap_or_else(|| Arc::new(key))
                    }
                    Err(err) => {
                        log::error!("No key for packets: {err}");
                        return None;
                    }
                }
            }
        };
        // Before CONFIG: who stores holds it and waits for the turn
        drop(turn);
        let mut config = CONFIG.write().unwrap();
        config.packet_key = text;
        config.store();
        Some(key)
    }

    /// The holder's public key, for a process that does not hold the key.
    pub fn set_holder_public_key(public_key: Vec<u8>) {
        if Self::holds_secrets() || public_key.len() != sign::PUBLICKEYBYTES {
            return;
        }
        *KEY_PAIR.lock().unwrap() = Some((Vec::new(), public_key));
    }

    /// The secrets in this process's config files: a key pair with a secret
    /// key, a stored permanent password with its salt, secret options. None
    /// when the files hold none.
    pub fn secrets_in_files() -> Option<ProfileSecrets> {
        let mut config = Config::load_::<Config>("");
        let mut secrets = ProfileSecrets::default();
        if !config.key_pair.0.is_empty() {
            secrets.key_pair = Some(std::mem::take(&mut config.key_pair));
        }
        if !config.password.is_empty()
            && Self::validate_or_decrypt_permanent_password_storage(&mut config).is_ok()
            && !config.password.is_empty()
        {
            secrets.permanent_password = Some((config.password, config.salt));
        }
        let config2 = Config::load_::<Config2>("2");
        for key in SECRET_OPTIONS {
            if let Some(value) = config2.options.get(*key).filter(|value| !value.is_empty()) {
                secrets.options.insert((*key).to_owned(), value.clone());
            }
        }
        let (unlock_pin, _, _) = decrypt_str_or_original(&config2.unlock_pin, PASSWORD_ENC_VERSION);
        if !unlock_pin.is_empty() {
            secrets.unlock_pin = Some(unlock_pin);
        }
        (!secrets.is_empty()).then_some(secrets)
    }

    /// Takes the old secrets out of a user profile after the service has
    /// acknowledged them. Processes that persist the secrets keep them.
    pub fn remove_secrets_from_files() -> bool {
        if Self::holds_secrets() && !Self::secrets_in_memory() {
            return false;
        }
        // A renamed NeoDesk app can have a second copy in its previous
        // profile, because the rename copies the settings for rollback.
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        let previous = if Self::secrets_in_memory() {
            let app_name = APP_NAME.read().unwrap();
            app_rename::old_app_name(&app_name).and_then(|name| {
                #[cfg(target_os = "macos")]
                let org = ORG.read().unwrap().clone();
                #[cfg(target_os = "linux")]
                let org = "";
                let old = directories_next::ProjectDirs::from("", &org, name)?;
                let dir = patch(old.config_dir().to_path_buf());
                Some((
                    dir.join(format!("{name}.toml")),
                    dir.join(format!("{name}2.toml")),
                ))
            })
        } else {
            None
        };
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        let removed = previous.map_or(false, |(config, settings)| {
            Self::strip_profile_secrets(config, settings)
        });
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let removed = false;

        Self::strip_profile_secrets(Config::file(), Config2::file()) | removed
    }

    fn strip_profile_secrets(config: PathBuf, settings: PathBuf) -> bool {
        let config_removed = {
            let _config = CONFIG.write().unwrap();
            strip_profile_file::<Config>(config, |stored| {
                if stored.key_pair == KeyPair::default()
                    && stored.password.is_empty()
                    && stored.packet_key.is_empty()
                {
                    return false;
                }
                stored.key_pair = Default::default();
                stored.packet_key.clear();
                stored.password.clear();
                true
            })
        };
        let settings_removed = {
            let _settings = CONFIG2.write().unwrap();
            strip_profile_file::<Config2>(settings, |stored| {
                let before = stored.options.len();
                remove_secret_options(&mut stored.options);
                let had_pin = !stored.unlock_pin.is_empty();
                stored.unlock_pin.clear();
                stored.options.len() != before || had_pin
            })
        };
        config_removed || settings_removed
    }

    /// Takes a key pair handed over by a process that does not hold the
    /// device's secrets: the copy an older version left in the person's
    /// profile (L442). Only when this process holds the secrets and has no
    /// key yet, and only an Ed25519 pair whose halves belong together. The
    /// key is registered again, so the server compares it with the one it
    /// holds.
    pub fn adopt_key_pair_if_none(key_pair: KeyPair) -> bool {
        if !Self::holds_secrets() || !is_ed25519_key_pair(&key_pair) {
            return false;
        }
        // Loaded first: loading may decrypt, which takes KEY_PAIR
        drop(CONFIG.read().unwrap());
        {
            let mut lock = KEY_PAIR.lock().unwrap();
            if lock.is_some() || !Config::load_::<Config>("").key_pair.0.is_empty() {
                return false;
            }
            *lock = Some(key_pair.clone());
        }
        let mut config = CONFIG.write().unwrap();
        config.key_pair = key_pair;
        config.key_confirmed = false;
        config.keys_confirmed = Default::default();
        config.store();
        true
    }

    /// Takes a stored permanent password and its salt handed over like
    /// [`Config::adopt_key_pair_if_none`]: only when this process holds the
    /// secrets, has no permanent password of its own and no preset one, and
    /// may change it.
    pub fn adopt_permanent_password_if_none(storage: &str, salt: &str) -> bool {
        if !Self::holds_secrets()
            || storage.is_empty()
            || Self::is_disable_change_permanent_password()
            || Self::has_usable_preset_password()
        {
            return false;
        }
        let mut config = CONFIG.write().unwrap();
        if !config.password.is_empty() {
            return false;
        }
        match Self::apply_permanent_password_storage_for_sync(&mut config, storage, salt) {
            Ok(true) => {
                config.store();
                drop(config);
                Self::clear_trusted_devices();
                true
            }
            _ => false,
        }
    }

    /// Takes a secret option handed over like
    /// [`Config::adopt_key_pair_if_none`]: only when this process holds the
    /// secrets and has no value for it.
    pub fn adopt_secret_option_if_none(key: &str, value: &str) -> bool {
        if !Self::holds_secrets()
            || !SECRET_OPTIONS.contains(&key)
            || value.is_empty()
            || !Self::get_option(key).is_empty()
        {
            return false;
        }
        Self::set_option(key.to_owned(), value.to_owned());
        true
    }

    /// Takes an unlock PIN handed over like [`Config::adopt_key_pair_if_none`]:
    /// only when this process holds the secrets, the PIN is not turned off
    /// and this process has none (neodeskapp/neodesk#680).
    pub fn adopt_unlock_pin_if_none(pin: &str) -> bool {
        if !Self::holds_secrets()
            || Self::secrets_in_memory()
            || pin.is_empty()
            || Self::is_disable_unlock_pin()
        {
            return false;
        }
        let mut config = CONFIG2.write().unwrap();
        if !config.unlock_pin.is_empty() {
            return false;
        }
        config.unlock_pin = pin.to_owned();
        config.store();
        true
    }

    /// This process's config for another process of the client, without the
    /// key pair and the stored permanent password: they never leave the
    /// process that holds them over IPC (L442).
    pub fn get_for_other_process() -> Config {
        let mut config = Self::get();
        config.key_pair = Default::default();
        config.packet_key.clear();
        config.password.clear();
        config
    }

    /// Takes a config another process of the client sent and keeps this
    /// process's key pair, stored permanent password and salt, whatever the
    /// config sent carries (L442).
    pub fn set_from_other_process(mut cfg: Config) -> bool {
        let own = CONFIG.read().unwrap();
        cfg.key_pair = own.key_pair.clone();
        cfg.packet_key = own.packet_key.clone();
        cfg.password = own.password.clone();
        cfg.salt = own.salt.clone();
        drop(own);
        Self::set(cfg)
    }

    /// Puts this process's ID, stored permanent password and salt into
    /// `sent`, and its unlock PIN and proxy into `sent2`, in place of what
    /// another process sent: the settings of a config that need the rights
    /// of Unlock (neodeskapp/neodesk#542). True when the config sent had
    /// another value for any of them.
    pub fn keep_locked_fields(sent: &mut Config, sent2: &mut Config2) -> bool {
        let mut kept = false;
        let own = CONFIG.read().unwrap();
        if sent.id != own.id || sent.enc_id != own.enc_id {
            sent.id = own.id.clone();
            sent.enc_id = own.enc_id.clone();
            kept = true;
        }
        if sent.password != own.password || sent.salt != own.salt {
            sent.password = own.password.clone();
            sent.salt = own.salt.clone();
            kept = true;
        }
        drop(own);
        let own2 = CONFIG2.read().unwrap();
        if sent2.unlock_pin != own2.unlock_pin {
            sent2.unlock_pin = own2.unlock_pin.clone();
            kept = true;
        }
        if sent2.socks != own2.socks {
            sent2.socks = own2.socks.clone();
            kept = true;
        }
        kept
    }

    /// Takes the config the person's server process sends the root service
    /// on Linux and macOS. It keeps the root service's key pair; only while
    /// the root service has none does the key pair sent become its key, on a
    /// first start.
    pub fn set_from_user_server(mut cfg: Config) -> bool {
        let adopt = Self::holds_secrets() && Self::get_existing_key_pair().is_none();
        if !adopt {
            cfg.key_pair = Self::get_existing_key_pair().unwrap_or_default();
            cfg.packet_key = CONFIG.read().unwrap().packet_key.clone();
        }
        Self::set(cfg)
    }

    /// The root service takes the person's `(config, config2)`: its own trusted
    /// list stays and the later floor is kept, like every process. When the
    /// permanent password or salt it takes really differs and the person's
    /// config brought no later floor than the service already had — an older
    /// app that changed the password without raising the floor — the service
    /// raises the floor itself, so the change still ends every trust. A newer
    /// app's later floor came with it and is kept, so a trust given after the
    /// change survives (neodeskapp/neodesk#1298).
    pub fn set_from_user_server_at_service(config: Config, config2: Config2) -> bool {
        let own_floor = CONFIG2.read().unwrap().trusted_floor;
        let before = Self::get_local_permanent_password_storage_and_salt();
        let changed = Self::set_from_user_server(config);
        let changed2 = Config2::set_from_user_server(config2);
        let after = Self::get_local_permanent_password_storage_and_salt();
        // A salt made for the first time, with no password before or after, is
        // no password change (#1298).
        let password_changed = after != before && !(before.0.is_empty() && after.0.is_empty());
        // The floor the two settled on: one from a clock ahead doesn't count
        if CONFIG2.read().unwrap().trusted_floor <= own_floor && password_changed {
            Self::clear_trusted_devices();
        }
        changed || changed2
    }

    /// Get existing key pair without generating a new one.
    /// Returns None if no key pair exists in cache or config file.
    pub fn get_existing_key_pair() -> Option<KeyPair> {
        let mut lock = KEY_PAIR.lock().unwrap();
        if let Some(p) = lock.as_ref() {
            return Some(p.clone());
        }
        if !Self::holds_secrets() || Self::secrets_in_memory() {
            return None;
        }

        // IMPORTANT: this path is called while holding KEY_PAIR lock.
        // Config::load_ must remain a raw conf load/deserialize path and must never
        // call decrypt_* / symmetric_crypt (directly or indirectly), otherwise this
        // can re-enter key loading and deadlock.
        let config = Config::load_::<Config>("");
        if !config.key_pair.0.is_empty() {
            *lock = Some(config.key_pair.clone());
            Some(config.key_pair)
        } else {
            None
        }
    }

    pub fn no_register_device() -> bool {
        BUILTIN_SETTINGS
            .read()
            .unwrap()
            .get(keys::OPTION_REGISTER_DEVICE)
            .map(|v| v == "N")
            .unwrap_or(false)
    }

    pub fn is_disable_change_permanent_password() -> bool {
        BUILTIN_SETTINGS
            .read()
            .unwrap()
            .get(keys::OPTION_DISABLE_CHANGE_PERMANENT_PASSWORD)
            .map(|v| v == "Y")
            .unwrap_or(false)
    }

    pub fn is_disable_change_id() -> bool {
        BUILTIN_SETTINGS
            .read()
            .unwrap()
            .get(keys::OPTION_DISABLE_CHANGE_ID)
            .map(|v| v == "Y")
            .unwrap_or(false)
    }

    pub fn is_disable_unlock_pin() -> bool {
        BUILTIN_SETTINGS
            .read()
            .unwrap()
            .get(keys::OPTION_DISABLE_UNLOCK_PIN)
            .map(|v| v == "Y")
            .unwrap_or(false)
    }

    pub fn get_id() -> String {
        let mut id = CONFIG.read().unwrap().id.clone();
        if id.is_empty() {
            if let Some(tmp) = Config::gen_id() {
                id = tmp;
                Config::set_id(&id);
            }
        }
        id
    }

    pub fn get_id_or(b: String) -> String {
        let a = CONFIG.read().unwrap().id.clone();
        if a.is_empty() {
            b
        } else {
            a
        }
    }

    pub fn get_options() -> HashMap<String, String> {
        let mut res = DEFAULT_SETTINGS.read().unwrap().clone();
        res.extend(CONFIG2.read().unwrap().options.clone());
        res.extend(OVERWRITE_SETTINGS.read().unwrap().clone());
        res
    }

    #[inline]
    fn purify_options(v: &mut HashMap<String, String>) {
        v.retain(|k, v| is_option_can_save(&OVERWRITE_SETTINGS, k, &DEFAULT_SETTINGS, v));
    }

    /// The options for another process of the client, without the secret
    /// options (L442).
    pub fn get_options_for_other_process() -> HashMap<String, String> {
        let mut options = Self::get_options();
        remove_secret_options(&mut options);
        remove_host_options(&mut options);
        options
    }

    /// Takes the options another process of the client sent and keeps this
    /// process's secret options (L442) and [`HOST_OPTIONS`], whatever the
    /// options sent carry.
    pub fn set_options_from_other_process(mut v: HashMap<String, String>) {
        // One write lock from reading what this process keeps to storing, so
        // a change this process makes meanwhile is neither lost nor undone
        let mut own = CONFIG2.write().unwrap();
        keep_secret_options(&mut v, &own.options);
        keep_host_options(&mut v, &own.options);
        Self::set_options_locked(&mut own, v);
    }

    pub fn set_options(v: HashMap<String, String>) {
        Self::set_options_locked(&mut CONFIG2.write().unwrap(), v);
    }

    /// [`Config::set_options`] with the lock already taken.
    fn set_options_locked(config: &mut Config2, mut v: HashMap<String, String>) {
        Self::purify_options(&mut v);
        if !Self::holds_secrets() {
            remove_secret_options(&mut v);
        }
        if config.options == v {
            return;
        }
        config.options = v;
        config.store();
    }

    pub fn get_option(k: &str) -> String {
        get_or(
            &OVERWRITE_SETTINGS,
            &CONFIG2.read().unwrap().options,
            &DEFAULT_SETTINGS,
            k,
        )
        .unwrap_or_default()
    }

    /// The option as the config file on disk has it now, for a process
    /// whose copy in memory nobody updates (the Windows service, which its
    /// server process doesn't sync).
    pub fn get_option_from_disk(k: &str) -> String {
        let stored = Config::load_::<Config2>("2");
        get_or(&OVERWRITE_SETTINGS, &stored.options, &DEFAULT_SETTINGS, k).unwrap_or_default()
    }

    pub fn get_bool_option(k: &str) -> bool {
        option2bool(k, &Self::get_option(k))
    }

    pub fn set_option(k: String, v: String) {
        if !Self::holds_secrets() && SECRET_OPTIONS.contains(&k.as_str()) {
            // The process that holds the device's secrets sets it (L442)
            return;
        }
        if !is_option_can_save(&OVERWRITE_SETTINGS, &k, &DEFAULT_SETTINGS, &v) {
            let mut config = CONFIG2.write().unwrap();
            if config.options.remove(&k).is_some() {
                config.store();
            }
            return;
        }
        let mut config = CONFIG2.write().unwrap();
        let v2 = if v.is_empty() { None } else { Some(&v) };
        if v2 != config.options.get(&k) {
            if v2.is_none() {
                config.options.remove(&k);
            } else {
                config.options.insert(k, v);
            }
            config.store();
        }
    }

    pub fn update_id() {
        // to-do: how about if one ip register a lot of ids?
        let id = Self::get_id();
        let mut rng = rand::thread_rng();
        let new_id = rng.gen_range(1_000_000_000..2_000_000_000).to_string();
        Config::set_id(&new_id);
        log::info!("id updated from {} to {}", id, new_id);
    }

    /// Sets the local permanent password.
    ///
    /// Returns `true` when the password is accepted or already matches the effective
    /// preset password. Returns `false` when changing the password is disabled or
    /// the new password cannot be prepared for storage.
    pub fn set_permanent_password(password: &str) -> bool {
        if Self::is_disable_change_permanent_password() || !Self::holds_secrets() {
            // A process that does not hold the device's secrets asks the
            // holder to change it (L442)
            return false;
        }
        let (preset_storage, preset_salt) = Self::get_preset_password_storage_and_salt();
        if preset_permanent_password_storage_matches_plain(&preset_storage, &preset_salt, password)
        {
            if CONFIG.read().unwrap().password.is_empty() {
                return true;
            }
        }

        let mut config = CONFIG.write().unwrap();

        let stored = if password.is_empty() {
            Some(String::new())
        } else {
            Self::compute_permanent_password_storage_for_update(&mut config, password)
        };
        let Some(stored) = stored else {
            log::error!("Failed to compute permanent password storage; refusing update");
            return false;
        };
        if stored == config.password {
            return true;
        }
        config.password = stored;
        // Raise the floor before storing the password, so a crash in between
        // can't leave the new password counting the old trusts (#1298).
        Self::clear_trusted_devices();
        config.store();
        true
    }

    fn compute_permanent_password_storage_for_update(
        config: &mut Config,
        password: &str,
    ) -> Option<String> {
        // Keep salt stable for user-initiated permanent password updates.
        // Salt should only change when service->user sync updates storage and salt as a pair.
        Self::ensure_permanent_password_salt(config);
        let h1 = compute_permanent_password_h1(password, &config.salt);
        encode_permanent_password_encrypted_storage_from_h1(&h1)
    }

    /// Returns the locally persisted permanent password storage and salt (NOT the hard/preset one).
    ///
    /// This function is side-effect free:
    /// - It does NOT call `get_salt()` (which may auto-generate salt).
    /// - It returns a consistent snapshot under a single lock.
    pub fn get_local_permanent_password_storage_and_salt() -> (String, String) {
        let config = CONFIG.read().unwrap();
        (config.password.clone(), config.salt.clone())
    }

    /// Persist permanent password storage and salt from service->user config sync.
    pub fn set_permanent_password_storage_for_sync(
        storage: &str,
        salt: &str,
    ) -> crate::ResultType<bool> {
        if !Self::holds_secrets() {
            return Ok(false);
        }
        let mut config = CONFIG.write().unwrap();
        if !Self::apply_permanent_password_storage_for_sync(&mut config, storage, salt)? {
            return Ok(false);
        }

        // Raise the floor before storing, so a crash in between can't leave the
        // new password counting the old trusts (#1298).
        Self::clear_trusted_devices();
        config.store();
        Ok(true)
    }

    fn apply_permanent_password_storage_for_sync(
        config: &mut Config,
        storage: &str,
        salt: &str,
    ) -> Result<bool> {
        if storage.is_empty() {
            if config.password.is_empty() && (salt.is_empty() || config.salt == salt) {
                return Ok(false);
            }
            config.password.clear();
            if !salt.is_empty() {
                config.salt = salt.to_owned();
            }
            return Ok(true);
        }
        if salt.is_empty() {
            return Err(anyhow!(
                "Refusing to persist permanent password storage without salt"
            ));
        }
        if decode_permanent_password_h1_from_storage(storage).is_none() {
            log::error!("Rejecting non-current permanent password storage sync payload");
            return Err(anyhow!("Invalid permanent password storage sync payload"));
        }
        if config.password == storage && config.salt == salt {
            return Ok(false);
        }

        config.password = storage.to_owned();
        config.salt = salt.to_owned();
        Ok(true)
    }

    pub fn has_permanent_password() -> bool {
        let (local_storage, local_salt) = Self::get_local_permanent_password_storage_and_salt();
        if !local_storage.is_empty() {
            return local_permanent_password_storage_is_usable_for_auth(
                &local_storage,
                &local_salt,
            );
        }
        Self::has_usable_preset_password()
    }

    fn has_usable_preset_password() -> bool {
        let (preset_storage, preset_salt) = Self::get_preset_password_storage_and_salt();
        preset_permanent_password_storage_is_usable_for_auth(&preset_storage, &preset_salt)
    }

    pub fn is_using_preset_password() -> bool {
        let (local_storage, _) = Self::get_local_permanent_password_storage_and_salt();
        local_storage.is_empty() && Self::has_usable_preset_password()
    }

    pub fn get_preset_password_storage_and_salt() -> (String, String) {
        let hard_settings = HARD_SETTINGS.read().unwrap();
        let storage = hard_settings.get("password").cloned().unwrap_or_default();
        let salt = hard_settings.get("salt").cloned().unwrap_or_default();
        (storage, salt)
    }

    pub fn get_effective_permanent_password_salt() -> String {
        let (local_storage, local_salt) = Self::get_local_permanent_password_storage_and_salt();
        if !local_storage.is_empty() {
            if local_permanent_password_storage_is_usable_for_auth(&local_storage, &local_salt) {
                return Self::get_salt();
            }
            return String::new();
        }
        let (preset_storage, preset_salt) = Self::get_preset_password_storage_and_salt();
        if !preset_salt.is_empty() {
            if preset_permanent_password_storage_is_usable_for_auth(&preset_storage, &preset_salt) {
                return preset_salt;
            }
            return String::new();
        }
        Self::get_salt()
    }

    pub fn has_local_permanent_password() -> bool {
        let (local_storage, local_salt) = Self::get_local_permanent_password_storage_and_salt();
        local_permanent_password_storage_is_usable_for_auth(&local_storage, &local_salt)
    }

    // This shouldn't happen under normal circumstances because the salt
    // should be automatically generated when migrating to hash storage.
    // Actually, it is better to avoid calling set_salt at all.
    pub fn set_salt(salt: &str) {
        let mut config = CONFIG.write().unwrap();
        if salt == config.salt {
            return;
        }
        if !password_is_empty_or_not_hashed(&config.password) {
            if config.salt.is_empty() {
                log::warn!("Salt is empty but permanent password is hashed and salt is empty");
            } else {
                log::error!("Refusing to set salt because permanent password is hashed");
                return;
            }
        }
        config.salt = salt.into();
        config.store();
    }

    pub fn get_salt() -> String {
        let config = CONFIG.read().unwrap();
        let mut salt = config.salt.clone();
        if salt.is_empty() {
            drop(config);
            salt = Config::get_auto_password(DEFAULT_SALT_LEN);
            Config::set_salt(&salt);
        }
        salt
    }

    pub fn set_socks(socks: Option<Socks5Server>) {
        if OVERWRITE_SETTINGS
            .read()
            .unwrap()
            .contains_key(keys::OPTION_PROXY_URL)
        {
            return;
        }

        let mut config = CONFIG2.write().unwrap();
        if config.socks == socks {
            return;
        }
        if config.socks.is_none() {
            let equal_to_default = |key: &str, value: &str| {
                DEFAULT_SETTINGS
                    .read()
                    .unwrap()
                    .get(key)
                    .map_or(false, |x| *x == value)
            };
            let contains_url = DEFAULT_SETTINGS
                .read()
                .unwrap()
                .get(keys::OPTION_PROXY_URL)
                .is_some();
            let url = equal_to_default(
                keys::OPTION_PROXY_URL,
                &socks.clone().unwrap_or_default().proxy,
            );
            let username = equal_to_default(
                keys::OPTION_PROXY_USERNAME,
                &socks.clone().unwrap_or_default().username,
            );
            let password = equal_to_default(
                keys::OPTION_PROXY_PASSWORD,
                &socks.clone().unwrap_or_default().password,
            );
            if contains_url && url && username && password {
                return;
            }
        }
        config.socks = socks;
        config.store();
    }

    #[inline]
    fn get_socks_from_custom_client_advanced_settings(
        settings: &HashMap<String, String>,
    ) -> Option<Socks5Server> {
        let url = settings.get(keys::OPTION_PROXY_URL)?;
        Some(Socks5Server {
            proxy: url.to_owned(),
            username: settings
                .get(keys::OPTION_PROXY_USERNAME)
                .map(|x| x.to_string())
                .unwrap_or_default(),
            password: settings
                .get(keys::OPTION_PROXY_PASSWORD)
                .map(|x| x.to_string())
                .unwrap_or_default(),
        })
    }

    pub fn get_socks() -> Option<Socks5Server> {
        Self::get_socks_from_custom_client_advanced_settings(&OVERWRITE_SETTINGS.read().unwrap())
            .or(CONFIG2.read().unwrap().socks.clone())
            .or(Self::get_socks_from_custom_client_advanced_settings(
                &DEFAULT_SETTINGS.read().unwrap(),
            ))
    }

    #[inline]
    pub fn is_proxy() -> bool {
        Self::get_network_type() != NetworkType::Direct
    }

    pub fn get_network_type() -> NetworkType {
        if OVERWRITE_SETTINGS
            .read()
            .unwrap()
            .get(keys::OPTION_PROXY_URL)
            .is_some()
        {
            return NetworkType::ProxySocks;
        }
        if CONFIG2.read().unwrap().socks.is_some() {
            return NetworkType::ProxySocks;
        }
        if DEFAULT_SETTINGS
            .read()
            .unwrap()
            .get(keys::OPTION_PROXY_URL)
            .is_some()
        {
            return NetworkType::ProxySocks;
        }
        NetworkType::Direct
    }

    pub fn get_unlock_pin() -> String {
        if Self::is_disable_unlock_pin() {
            return String::new();
        }
        CONFIG2.read().unwrap().unlock_pin.clone()
    }

    /// Sets the unlock PIN in the process that holds the device's secrets;
    /// another process keeps none (neodeskapp/neodesk#439).
    pub fn set_unlock_pin(pin: &str) {
        if Self::is_disable_unlock_pin() || !Self::holds_secrets() {
            return;
        }
        let mut config = CONFIG2.write().unwrap();
        if pin == config.unlock_pin {
            return;
        }
        config.unlock_pin = pin.to_string();
        config.store();
    }

    pub fn get_trusted_devices_json() -> String {
        serde_json::to_string(&Self::get_trusted_devices()).unwrap_or_default()
    }

    pub fn get_trusted_devices() -> Vec<TrustedDevice> {
        let (devices, synced) = TRUSTED_DEVICES.read().unwrap().clone();
        if synced {
            return devices;
        }
        // Fill the cache while still holding the read lock on CONFIG2, in the
        // same lock order as set_locked, so a set in between leaves the cache
        // stale rather than refilled with the old list. set_trusted_devices
        // takes the write lock, so it runs only after the read lock is let go.
        let config2 = CONFIG2.read().unwrap();
        let floor = config2.trusted_floor;
        let (decrypted, succ, store) =
            decrypt_str_or_original(&config2.trusted_devices, PASSWORD_ENC_VERSION);
        if !succ {
            return Default::default();
        }
        let mut devices: Vec<TrustedDevice> = serde_json::from_str(&decrypted).unwrap_or_default();
        let len = devices.len();
        // What stays in the file: a v2 key and inside 90 days. A future-dated
        // entry stays, so a clock behind doesn't delete it for good (#1298).
        devices.retain(|d| d.valid());
        let rewrite = store || devices.len() != len;
        // What counts now: not in the future and after the floor, which a
        // password change or "remove all" moved past the old trusts (#1298).
        let counting: Vec<TrustedDevice> =
            devices.iter().filter(|d| d.counts(floor)).cloned().collect();
        *TRUSTED_DEVICES.write().unwrap() = (counting.clone(), true);
        drop(config2);
        if rewrite {
            Self::set_trusted_devices(devices);
        }
        counting
    }

    fn set_trusted_devices(mut trusted_devices: Vec<TrustedDevice>) {
        trusted_devices.retain(|d| d.valid());
        let devices = serde_json::to_string(&trusted_devices).unwrap_or_default();
        let max_len = 1024 * 1024;
        if devices.bytes().len() > max_len {
            log::error!("Trusted devices too large: {}", devices.bytes().len());
            return;
        }
        let devices = encrypt_str_or_original(&devices, PASSWORD_ENC_VERSION, max_len);
        let mut config = CONFIG2.write().unwrap();
        config.trusted_devices = devices;
        config.store();
        // The cache holds what counts now, like get_trusted_devices: the file
        // keeps a future-dated entry, but it does not count (#1298).
        let floor = config.trusted_floor;
        trusted_devices.retain(|d| d.counts(floor));
        *TRUSTED_DEVICES.write().unwrap() = (trusted_devices, true);
    }

    /// At most this many trusted entries per caller id, so several accounts on
    /// one computer (one id, a name each) keep their own; the oldest goes when
    /// the list for an id is full.
    pub const MAX_TRUSTED_PER_ID: usize = 10;

    /// The entries to keep when the list is stored again: the ones that count,
    /// and the future-dated ones after the floor, which count once the clock is
    /// right (#1298).
    fn stored_trusted_devices() -> Vec<TrustedDevice> {
        let config2 = CONFIG2.read().unwrap();
        let (decrypted, succ, _) =
            decrypt_str_or_original(&config2.trusted_devices, PASSWORD_ENC_VERSION);
        if !succ {
            return Default::default();
        }
        let mut devices: Vec<TrustedDevice> = serde_json::from_str(&decrypted).unwrap_or_default();
        devices.retain(|d| d.valid() && d.time > config2.trusted_floor);
        devices
    }

    pub fn add_trusted_device(device: TrustedDevice) {
        // Read before the floor goes down below, so that no entry the floor
        // ended comes back.
        let mut devices = Self::stored_trusted_devices();
        // A floor in the future (a clock set back, or a future value synced in)
        // must not block new trusts forever: bring it down to now, so a trust
        // given from now on counts. The trust's own time is left alone, since
        // it also dates the 90-day life (#1298).
        {
            let mut config = CONFIG2.write().unwrap();
            let now = crate::get_time();
            if config.trusted_floor >= now {
                config.trusted_floor = now - 1;
                config.store();
                TRUSTED_DEVICES.write().unwrap().1 = false;
            }
        }
        // One entry per caller id and name: the same account trusting this
        // device again (it lost its key, or the device replaced it) replaces
        // its old key, so the list shows one row per computer and account, and
        // removing that row takes its key out. Other accounts on the same
        // computer (a different name) keep their own (#1298).
        devices.retain(|d| !(d.id == device.id && d.name == device.name));
        let drop: Vec<Bytes> = {
            let mut same: Vec<&TrustedDevice> =
                devices.iter().filter(|d| d.id == device.id).collect();
            if same.len() + 1 > Self::MAX_TRUSTED_PER_ID {
                same.sort_by_key(|d| d.time);
                same.iter()
                    .take(same.len() + 1 - Self::MAX_TRUSTED_PER_ID)
                    .map(|d| d.key.clone())
                    .collect()
            } else {
                Vec::new()
            }
        };
        if !drop.is_empty() {
            devices.retain(|d| !drop.contains(&d.key));
        }
        devices.push(device);
        Self::set_trusted_devices(devices);
    }

    /// The stored trust key for caller `id` that equals `key`, when a valid
    /// entry has it; None otherwise. The login checks the key the caller sent
    /// is one this device trusts for that id, which lets several accounts on
    /// one computer each prove with their own key (neodeskapp/neodesk#1298).
    pub fn trusted_device_key_match(id: &str, key: &[u8]) -> Option<Bytes> {
        if key.is_empty() {
            return None;
        }
        Self::get_trusted_devices()
            .into_iter()
            .find(|d| d.valid() && d.id == id && d.key.as_ref() == key)
            .map(|d| d.key)
    }

    pub fn remove_trusted_devices(keys: &Vec<Bytes>) {
        let mut devices = Self::stored_trusted_devices();
        devices.retain(|d| !keys.contains(&d.key));
        Self::set_trusted_devices(devices);
    }

    pub fn clear_trusted_devices() {
        Self::raise_trusted_floor(crate::get_time());
        Self::set_trusted_devices(Default::default());
    }

    /// Moves the floor forward to `at` (ms), never backward, so trusts at or
    /// before it stop counting, and drops the read cache (#1298).
    fn raise_trusted_floor(at: i64) {
        let mut config = CONFIG2.write().unwrap();
        if at <= config.trusted_floor {
            return;
        }
        config.trusted_floor = at;
        config.store();
        TRUSTED_DEVICES.write().unwrap().1 = false;
    }

    pub fn get() -> Config {
        return CONFIG.read().unwrap().clone();
    }

    // TODO: `Config::set()` does not invalidate trusted devices when permanent password/salt changes.
    // This matches historical behavior, but may need revisiting in a separate PR.
    pub fn set(mut cfg: Config) -> bool {
        if !Self::holds_secrets() {
            cfg.key_pair = Default::default();
            cfg.packet_key.clear();
            cfg.password.clear();
        }
        let mut lock = CONFIG.write().unwrap();
        if *lock == cfg {
            return false;
        }
        *lock = cfg;
        lock.store();
        // Drop CONFIG lock before acquiring KEY_PAIR lock to avoid potential deadlock.
        #[cfg(target_os = "macos")]
        let new_key_pair = lock.key_pair.clone();
        drop(lock);
        #[cfg(target_os = "macos")]
        Self::invalidate_key_pair_cache_if_changed(&new_key_pair);
        true
    }

    /// Invalidate KEY_PAIR cache if it differs from the new key_pair.
    /// Use None to invalidate the cache instead of Some(key_pair).
    /// If we use Some with an empty key_pair, get_key_pair() would always return
    /// the empty key_pair from cache without regenerating.
    /// By clearing the cache, get_key_pair() will reload and regenerate if needed.
    #[cfg(target_os = "macos")]
    fn invalidate_key_pair_cache_if_changed(new_key_pair: &KeyPair) {
        let mut key_pair_cache = KEY_PAIR.lock().unwrap();
        if let Some(cached) = key_pair_cache.as_ref() {
            if cached != new_key_pair {
                *key_pair_cache = None;
                log::info!("key pair cache invalidated");
            }
        }
    }

    fn with_extension(path: PathBuf) -> PathBuf {
        let ext = path.extension();
        if let Some(ext) = ext {
            let ext = format!("{}.toml", ext.to_string_lossy());
            path.with_extension(ext)
        } else {
            path.with_extension("toml")
        }
    }
}

const PEERS: &str = "peers";

impl PeerConfig {
    pub fn load(id: &str) -> PeerConfig {
        let _lock = CONFIG.read().unwrap();
        match confy::load_path(Self::path(id)) {
            Ok(config) => {
                let mut config: PeerConfig = config;
                let mut store = false;
                let (password, _, store2) =
                    decrypt_vec_or_original(&config.password, PASSWORD_ENC_VERSION);
                config.password = password;
                store = store || store2;
                for opt in ["rdp_password", "os-username", "os-password", "nd-trusted-secret"] {
                    if let Some(v) = config.options.get_mut(opt) {
                        let (encrypted, _, store2) =
                            decrypt_str_or_original(v, PASSWORD_ENC_VERSION);
                        *v = encrypted;
                        store = store || store2;
                    }
                }
                if store {
                    config.store_(id);
                }
                config
            }
            Err(err) => {
                if let confy::ConfyError::GeneralLoadError(err) = &err {
                    if err.kind() == std::io::ErrorKind::NotFound {
                        return Default::default();
                    }
                }
                log::error!("Failed to load peer config '{}': {}", id, err);
                Default::default()
            }
        }
    }

    pub fn store(&self, id: &str) {
        let _lock = CONFIG.read().unwrap();
        self.store_(id);
    }

    fn store_(&self, id: &str) {
        let mut config = self.clone();
        config.password =
            encrypt_vec_or_original(&config.password, PASSWORD_ENC_VERSION, ENCRYPT_MAX_LEN);
        for opt in ["rdp_password", "os-username", "os-password", "nd-trusted-secret"] {
            if let Some(v) = config.options.get_mut(opt) {
                *v = encrypt_str_or_original(v, PASSWORD_ENC_VERSION, ENCRYPT_MAX_LEN)
            }
        }
        if let Err(err) = store_path(Self::path(id), config) {
            log::error!("Failed to store config: {}", err);
        }
        NEW_STORED_PEER_CONFIG.lock().unwrap().insert(id.to_owned());
    }

    pub fn remove(id: &str) {
        fs::remove_file(Self::path(id)).ok();
    }

    fn path(id: &str) -> PathBuf {
        //If the id contains invalid chars, encode it
        let forbidden_paths = Regex::new(r".*[<>:/\\|\?\*].*");
        let path: PathBuf;
        if let Ok(forbidden_paths) = forbidden_paths {
            let id_encoded = if forbidden_paths.is_match(id) {
                "base64_".to_string() + base64::encode(id, base64::Variant::Original).as_str()
            } else {
                id.to_string()
            };
            path = [PEERS, id_encoded.as_str()].iter().collect();
        } else {
            log::warn!("Regex create failed: {:?}", forbidden_paths.err());
            // fallback for failing to create this regex.
            path = [PEERS, id.replace(":", "_").as_str()].iter().collect();
        }
        Config::with_extension(Config::path(path))
    }

    // The number of peers to load in the first round when showing the peers card list in the main window.
    // When there're too many peers, loading all of them at once will take a long time.
    // We can load them in two rouds, the first round loads the first 100 peers, and the second round loads the rest.
    // Then the UI will show the first 100 peers first, and the rest will be loaded and shown later.
    pub const BATCH_LOADING_COUNT: usize = 100;

    pub fn get_vec_id_modified_time_path(
        id_filters: &Option<Vec<String>>,
    ) -> Vec<(String, SystemTime, PathBuf)> {
        if let Ok(peers) = Config::path(PEERS).read_dir() {
            let mut vec_id_modified_time_path = peers
                .into_iter()
                .filter_map(|res| match res {
                    Ok(res) => {
                        let p = res.path();
                        if p.is_file()
                            && p.extension().map(|p| p.to_str().unwrap_or("")) == Some("toml")
                        {
                            Some(p)
                        } else {
                            None
                        }
                    }
                    _ => None,
                })
                .map(|p| {
                    let id = p
                        .file_stem()
                        .map(|p| p.to_str().unwrap_or(""))
                        .unwrap_or("")
                        .to_owned();

                    let id_decoded_string = if id.starts_with("base64_") && id.len() != 7 {
                        let id_decoded =
                            base64::decode(&id[7..], base64::Variant::Original).unwrap_or_default();
                        String::from_utf8_lossy(&id_decoded).as_ref().to_owned()
                    } else {
                        id
                    };
                    (id_decoded_string, p)
                })
                .filter(|(id, _)| {
                    let Some(filters) = id_filters else {
                        return true;
                    };
                    filters.contains(id)
                })
                .map(|(id, p)| {
                    let t = crate::get_modified_time(&p);
                    (id, t, p)
                })
                .collect::<Vec<_>>();
            vec_id_modified_time_path.sort_unstable_by(|a, b| b.1.cmp(&a.1));
            vec_id_modified_time_path
        } else {
            vec![]
        }
    }

    #[inline]
    async fn preload_file_async(path: PathBuf) {
        let _ = tokio::fs::File::open(path).await;
    }

    #[tokio::main(flavor = "current_thread")]
    async fn preload_peers_async() {
        let now = std::time::Instant::now();
        let vec_id_modified_time_path = Self::get_vec_id_modified_time_path(&None);
        let total_count = vec_id_modified_time_path.len();
        let mut futs = vec![];
        for (_, _, path) in vec_id_modified_time_path.into_iter() {
            futs.push(Self::preload_file_async(path));
            if futs.len() >= Self::BATCH_LOADING_COUNT {
                let first_load_start = std::time::Instant::now();
                futures::future::join_all(futs).await;
                if first_load_start.elapsed().as_millis() < 10 {
                    // No need to preload the rest if the first load is fast.
                    return;
                }
                futs = vec![];
            }
        }
        if !futs.is_empty() {
            futures::future::join_all(futs).await;
        }
        log::info!(
            "Preload peers done in {:?}, batch_count: {}, total: {}",
            now.elapsed(),
            Self::BATCH_LOADING_COUNT,
            total_count
        );
    }

    // We have to preload all peers in a background thread.
    // Because we find that opening files the first time after the system (Windows) booting will be very slow, up to 200~400ms.
    // The reason is that the Windows has "Microsoft Defender Antivirus Service" running in the background, which will scan the file when it's opened the first time.
    // So we have to preload all peers in a background thread to avoid the delay when opening the file the first time.
    // We can temporarily stop "Microsoft Defender Antivirus Service" or add the fold to the white list, to verify this. But don't do this in the release version.
    pub fn preload_peers() {
        std::thread::spawn(|| {
            Self::preload_peers_async();
        });
    }

    pub fn peers(id_filters: Option<Vec<String>>) -> Vec<(String, SystemTime, PeerConfig)> {
        let vec_id_modified_time_path = Self::get_vec_id_modified_time_path(&id_filters);
        Self::batch_peers(
            &vec_id_modified_time_path,
            0,
            Some(vec_id_modified_time_path.len()),
        )
        .0
    }

    pub fn batch_peers(
        all: &Vec<(String, SystemTime, PathBuf)>,
        from: usize,
        to: Option<usize>,
    ) -> (Vec<(String, SystemTime, PeerConfig)>, usize) {
        if from >= all.len() {
            return (vec![], 0);
        }

        let to = match to {
            Some(to) => to.min(all.len()),
            None => (from + Self::BATCH_LOADING_COUNT).min(all.len()),
        };

        // to <= from is unexpected, but we can just return an empty vec in this case.
        if to <= from {
            return (vec![], from);
        }

        let peers: Vec<_> = all[from..to]
            .iter()
            .map(|(id, t, p)| {
                let c = PeerConfig::load(&id);
                if c.info.platform.is_empty() {
                    fs::remove_file(p).ok();
                }
                (id.clone(), t.clone(), c)
            })
            .filter(|p| !p.2.info.platform.is_empty())
            .collect();
        (peers, to)
    }

    pub fn exists(id: &str) -> bool {
        Self::path(id).exists()
    }

    serde_field_string!(
        default_view_style,
        deserialize_view_style,
        UserDefaultConfig::read(keys::OPTION_VIEW_STYLE)
    );
    serde_field_string!(
        default_keyboard_mode,
        deserialize_keyboard_mode,
        if cfg!(any(target_os = "android", target_os = "ios")) {
            // Mobile controllers keep their automatic mode when no mode was saved.
            String::new()
        } else {
            UserDefaultConfig::read(keys::OPTION_KEYBOARD_MODE)
        }
    );
    serde_field_string!(
        default_scroll_style,
        deserialize_scroll_style,
        UserDefaultConfig::read(keys::OPTION_SCROLL_STYLE)
    );
    serde_field_string!(
        default_image_quality,
        deserialize_image_quality,
        UserDefaultConfig::read(keys::OPTION_IMAGE_QUALITY)
    );
    serde_field_string!(
        default_reverse_mouse_wheel,
        deserialize_reverse_mouse_wheel,
        UserDefaultConfig::read(keys::OPTION_REVERSE_MOUSE_WHEEL)
    );
    serde_field_string!(
        default_displays_as_individual_windows,
        deserialize_displays_as_individual_windows,
        UserDefaultConfig::read(keys::OPTION_DISPLAYS_AS_INDIVIDUAL_WINDOWS)
    );
    serde_field_string!(
        default_use_all_my_displays_for_the_remote_session,
        deserialize_use_all_my_displays_for_the_remote_session,
        UserDefaultConfig::read(keys::OPTION_USE_ALL_MY_DISPLAYS_FOR_THE_REMOTE_SESSION)
    );

    fn default_custom_image_quality() -> Vec<i32> {
        let f: f64 = UserDefaultConfig::read(keys::OPTION_CUSTOM_IMAGE_QUALITY)
            .parse()
            .unwrap_or(50.0);
        vec![f as _]
    }

    fn deserialize_custom_image_quality<'de, D>(deserializer: D) -> Result<Vec<i32>, D::Error>
    where
        D: de::Deserializer<'de>,
    {
        let v: Vec<i32> = de::Deserialize::deserialize(deserializer)?;
        if v.len() == 1 && v[0] >= 10 && v[0] <= 0xFFF {
            Ok(v)
        } else {
            Ok(Self::default_custom_image_quality())
        }
    }

    fn default_options() -> HashMap<String, String> {
        let mut mp: HashMap<String, String> = Default::default();
        let _ = [
            keys::OPTION_CODEC_PREFERENCE,
            keys::OPTION_CUSTOM_FPS,
            keys::OPTION_FPS_MODE,
            keys::OPTION_ZOOM_CURSOR,
            keys::OPTION_I444,
            keys::OPTION_SWAP_LEFT_RIGHT_MOUSE,
            keys::OPTION_COLLAPSE_TOOLBAR,
        ]
        .map(|key| {
            mp.insert(key.to_owned(), UserDefaultConfig::read(key));
        });
        mp
    }

    fn default_trackpad_speed() -> i32 {
        UserDefaultConfig::read(keys::OPTION_TRACKPAD_SPEED)
            .parse()
            .unwrap_or(100)
    }

    fn deserialize_trackpad_speed<'de, D>(deserializer: D) -> Result<i32, D::Error>
    where
        D: de::Deserializer<'de>,
    {
        let v: i32 = de::Deserialize::deserialize(deserializer)?;
        if v >= 10 && v <= 1000 {
            Ok(v)
        } else {
            Ok(Self::default_trackpad_speed())
        }
    }

    fn default_edge_scroll_edge_thickness() -> i32 {
        UserDefaultConfig::read(keys::OPTION_EDGE_SCROLL_EDGE_THICKNESS)
            .parse()
            .unwrap_or(100)
    }

    fn deserialize_edge_scroll_edge_thickness<'de, D>(deserializer: D) -> Result<i32, D::Error>
    where
        D: de::Deserializer<'de>,
    {
        let v: i32 = de::Deserialize::deserialize(deserializer)?;
        if v >= 20 && v <= 150 {
            Ok(v)
        } else {
            Ok(Self::default_edge_scroll_edge_thickness())
        }
    }
}

serde_field_bool!(
    ShowRemoteCursor,
    "show_remote_cursor",
    default_show_remote_cursor,
    "ShowRemoteCursor::default_show_remote_cursor"
);
serde_field_bool!(
    FollowRemoteCursor,
    "follow_remote_cursor",
    default_follow_remote_cursor,
    "FollowRemoteCursor::default_follow_remote_cursor"
);

serde_field_bool!(
    FollowRemoteWindow,
    "follow_remote_window",
    default_follow_remote_window,
    "FollowRemoteWindow::default_follow_remote_window"
);
serde_field_bool!(
    ShowQualityMonitor,
    "show_quality_monitor",
    default_show_quality_monitor,
    "ShowQualityMonitor::default_show_quality_monitor"
);
serde_field_bool!(
    DisableAudio,
    "disable_audio",
    default_disable_audio,
    "DisableAudio::default_disable_audio"
);
serde_field_bool!(
    EnableFileCopyPaste,
    "enable-file-copy-paste",
    default_enable_file_copy_paste,
    "EnableFileCopyPaste::default_enable_file_copy_paste"
);
serde_field_bool!(
    DisableClipboard,
    "disable_clipboard",
    default_disable_clipboard,
    "DisableClipboard::default_disable_clipboard"
);
serde_field_bool!(
    LockAfterSessionEnd,
    "lock_after_session_end",
    default_lock_after_session_end,
    "LockAfterSessionEnd::default_lock_after_session_end"
);
serde_field_bool!(
    TerminalPersistent,
    "terminal-persistent",
    default_terminal_persistent,
    "TerminalPersistent::default_terminal_persistent"
);
serde_field_bool!(
    PrivacyMode,
    "privacy_mode",
    default_privacy_mode,
    "PrivacyMode::default_privacy_mode"
);

serde_field_bool!(
    AllowSwapKey,
    "allow_swap_key",
    default_allow_swap_key,
    "AllowSwapKey::default_allow_swap_key"
);

serde_field_bool!(
    ViewOnly,
    "view_only",
    default_view_only,
    "ViewOnly::default_view_only"
);

serde_field_bool!(
    ShowMyCursor,
    "show_my_cursor",
    default_show_my_cursor,
    "ShowMyCursor::default_show_my_cursor"
);

serde_field_bool!(
    SyncInitClipboard,
    "sync-init-clipboard",
    default_sync_init_clipboard,
    "SyncInitClipboard::default_sync_init_clipboard"
);

#[derive(Debug, Default, Serialize, Deserialize, Clone)]
pub struct LocalConfig {
    #[serde(default, deserialize_with = "deserialize_string")]
    remote_id: String, // latest used one
    #[serde(default, deserialize_with = "deserialize_string")]
    kb_layout_type: String,
    #[serde(default, deserialize_with = "deserialize_size")]
    size: Size,
    #[serde(default, deserialize_with = "deserialize_vec_string")]
    pub fav: Vec<String>,
    // NeoDesk incoming-only connection policy. Scalars must come before the
    // maps below: `confy` serialises through `toml` 0.5, which emits maps as
    // tables and rejects any primitive value that follows one. With a scalar
    // after a table every save failed with
    //   "Failed to serialize configuration data into TOML"
    // and the `_local` config silently stopped persisting (issue #497).
    #[serde(default, deserialize_with = "deserialize_string")]
    neodesk_connection_mode: String,
    #[serde(default)]
    neodesk_connection_mode_revision: u64,
    #[serde(default, deserialize_with = "deserialize_string")]
    neodesk_connection_mode_command_id: String,
    #[serde(default, deserialize_with = "deserialize_string")]
    neodesk_connection_mode_status: String,
    #[serde(default, deserialize_with = "deserialize_string")]
    neodesk_connection_mode_error: String,
    // The public key of the server that set the mode, see `connection_mode_counts`.
    #[serde(default, deserialize_with = "deserialize_string")]
    neodesk_connection_mode_server: String,
    // Maps last (see the note above): emitted as TOML tables.
    #[serde(default, deserialize_with = "deserialize_hashmap_string_string")]
    options: HashMap<String, String>,
    // Various data for flutter ui
    #[serde(default, deserialize_with = "deserialize_hashmap_string_string")]
    ui_flutter: HashMap<String, String>,
}

impl LocalConfig {
    fn load() -> LocalConfig {
        Config::load_::<LocalConfig>("_local")
    }

    fn store(&self) {
        Config::store_(self, "_local");
    }

    /// Changes this process's copy as `change` says and stores it when
    /// `change` returns true. See [`change_local_config_file`]: the window
    /// and the person's server process keep the same file.
    fn change(change: impl FnOnce(&mut LocalConfig) -> bool) {
        let mut config = LOCAL_CONFIG.write().unwrap();
        let file = Config::file_("_local");
        *config = change_local_config_file(&file, &config, change);
    }

    pub fn get_kb_layout_type() -> String {
        LOCAL_CONFIG.read().unwrap().kb_layout_type.clone()
    }

    pub fn set_kb_layout_type(kb_layout_type: String) {
        Self::change(|config| {
            config.kb_layout_type = kb_layout_type;
            true
        });
    }

    pub fn get_size() -> Size {
        LOCAL_CONFIG.read().unwrap().size
    }

    pub fn set_size(x: i32, y: i32, w: i32, h: i32) {
        let size = (x, y, w, h);
        if size.2 < 300 || size.3 < 300 {
            return;
        }
        Self::change(|config| {
            if size == config.size {
                return false;
            }
            config.size = size;
            true
        });
    }

    pub fn set_remote_id(remote_id: &str) {
        Self::change(|config| {
            if remote_id == config.remote_id {
                return false;
            }
            config.remote_id = remote_id.into();
            true
        });
    }

    pub fn get_remote_id() -> String {
        LOCAL_CONFIG.read().unwrap().remote_id.clone()
    }

    pub fn set_fav(fav: Vec<String>) {
        Self::change(|config| {
            if config.fav == fav {
                return false;
            }
            config.fav = fav;
            true
        });
    }

    pub fn get_fav() -> Vec<String> {
        LOCAL_CONFIG.read().unwrap().fav.clone()
    }

    pub fn get_option(k: &str) -> String {
        get_or(
            &OVERWRITE_LOCAL_SETTINGS,
            &LOCAL_CONFIG.read().unwrap().options,
            &DEFAULT_LOCAL_SETTINGS,
            k,
        )
        .unwrap_or_default()
    }

    // Usually get_option should be used.
    pub fn get_option_from_file(k: &str) -> String {
        get_or(
            &OVERWRITE_LOCAL_SETTINGS,
            &Self::load().options,
            &DEFAULT_LOCAL_SETTINGS,
            k,
        )
        .unwrap_or_default()
    }

    pub fn get_bool_option(k: &str) -> bool {
        option2bool(k, &Self::get_option(k))
    }

    pub fn set_option(k: String, v: String) {
        if !is_option_can_save(&OVERWRITE_LOCAL_SETTINGS, &k, &DEFAULT_LOCAL_SETTINGS, &v) {
            Self::change(|config| config.options.remove(&k).is_some());
            return;
        }
        Self::change(|config| {
            // The custom client will explictly set "default" as the default language.
            let is_custom_client_default_lang = k == keys::OPTION_LANGUAGE && v == "default";
            if is_custom_client_default_lang {
                config.options.insert(k, "".to_owned());
                return true;
            }
            let v2 = if v.is_empty() { None } else { Some(&v) };
            if v2 == config.options.get(&k) {
                return false;
            }
            if v2.is_none() {
                config.options.remove(&k);
            } else {
                config.options.insert(k, v);
            }
            true
        });
    }

    pub fn get_flutter_option(k: &str) -> String {
        get_or(
            &OVERWRITE_LOCAL_SETTINGS,
            &LOCAL_CONFIG.read().unwrap().ui_flutter,
            &DEFAULT_LOCAL_SETTINGS,
            k,
        )
        .unwrap_or_default()
    }

    pub fn set_flutter_option(k: String, v: String) {
        Self::change(|config| {
            let v2 = if v.is_empty() { None } else { Some(&v) };
            if v2 == config.ui_flutter.get(&k) {
                return false;
            }
            if v2.is_none() {
                config.ui_flutter.remove(&k);
            } else {
                config.ui_flutter.insert(k, v);
            }
            true
        });
    }

    /// The connection mode the configured server set, or one no server set.
    pub fn get_connection_mode() -> String {
        Self::read_connection_mode(|config| config.neodesk_connection_mode.clone())
    }

    pub fn get_connection_mode_revision() -> u64 {
        Self::read_connection_mode(|config| config.neodesk_connection_mode_revision)
    }

    pub fn get_connection_mode_command_id() -> String {
        Self::read_connection_mode(|config| config.neodesk_connection_mode_command_id.clone())
    }

    pub fn get_connection_mode_status() -> String {
        Self::read_connection_mode(|config| config.neodesk_connection_mode_status.clone())
    }

    pub fn get_connection_mode_error() -> String {
        Self::read_connection_mode(|config| config.neodesk_connection_mode_error.clone())
    }

    /// Keeps what the configured server said about the connection mode.
    pub fn set_connection_mode_policy(
        mode: &str,
        revision: u64,
        command_id: &str,
        status: &str,
        error: &str,
    ) {
        let server_key = Self::configured_server_key();
        Self::change(|config| {
            config.put_connection_mode(&server_key, mode, revision, command_id, status, error)
        });
    }

    /// Takes a mode a server set before its key was kept as the configured
    /// server's. For the start of the service, before the settings change.
    pub fn mark_connection_mode_server() {
        let server_key = Self::configured_server_key();
        if LOCAL_CONFIG.read().unwrap().connection_mode_unmarked(&server_key) {
            Self::change(|config| {
                let unmarked = config.connection_mode_unmarked(&server_key);
                if unmarked {
                    config.neodesk_connection_mode_server = server_key;
                }
                unmarked
            });
        }
    }

    fn configured_server_key() -> String {
        Config::get_option(keys::OPTION_KEY).trim().to_owned()
    }

    fn read_connection_mode<T: Default>(read: impl FnOnce(&LocalConfig) -> T) -> T {
        let server_key = Self::configured_server_key();
        let config = LOCAL_CONFIG.read().unwrap();
        if config.connection_mode_counts(&server_key) {
            read(&config)
        } else {
            T::default()
        }
    }

    /// Whether the kept mode counts with `server_key` in the settings. It
    /// belongs to the server that set it: after a move the device has no mode
    /// and no revision, so the new server's first change is taken, and the
    /// same server at a new address, or the device back at it, finds its own.
    /// Without a kept key the mode counts.
    fn connection_mode_counts(&self, server_key: &str) -> bool {
        self.neodesk_connection_mode_server.is_empty()
            || self.neodesk_connection_mode_server == server_key
    }

    /// Whether a server set the mode (its changes count from revision 1) and
    /// its key isn't kept yet.
    fn connection_mode_unmarked(&self, server_key: &str) -> bool {
        self.neodesk_connection_mode_server.is_empty()
            && self.neodesk_connection_mode_revision > 0
            && !server_key.is_empty()
    }

    /// Returns whether anything is to be stored: a refused change of a new
    /// server that has set nothing yet leaves the former server's mode.
    fn put_connection_mode(
        &mut self,
        server_key: &str,
        mode: &str,
        revision: u64,
        command_id: &str,
        status: &str,
        error: &str,
    ) -> bool {
        if revision == 0 && !self.connection_mode_counts(server_key) {
            return false;
        }
        self.neodesk_connection_mode = mode.to_owned();
        self.neodesk_connection_mode_revision = revision;
        self.neodesk_connection_mode_command_id = command_id.to_owned();
        self.neodesk_connection_mode_status = status.to_owned();
        self.neodesk_connection_mode_error = error.to_owned();
        // Revision 0 is a mode no server set
        self.neodesk_connection_mode_server = if revision > 0 {
            server_key.to_owned()
        } else {
            String::new()
        };
        true
    }
}

/// Changes the `_local` config in `file` as `change` says, storing it when
/// `change` returns true, and returns the config the process keeps.
///
/// The window and the person's server process of an installed client on
/// Linux and macOS run as the same user and keep the same `_local` file,
/// each with a copy in memory. Stored from that copy, a change from one
/// dropped what the other had written since it loaded the file: the server
/// process's telemetry and enrollment state took out the language and theme
/// the window had just saved, and the window's next setting took out the
/// server process's. A change starts from what the file holds now; only a
/// file that doesn't read (gone, or a write in progress) leaves `memory`.
fn change_local_config_file(
    file: &Path,
    memory: &LocalConfig,
    change: impl FnOnce(&mut LocalConfig) -> bool,
) -> LocalConfig {
    let mut config = match confy::load_path::<LocalConfig>(file) {
        Ok(on_disk) => on_disk,
        Err(_) => memory.clone(),
    };
    if change(&mut config) {
        if let Err(err) = store_path(file.to_path_buf(), &config) {
            log::error!("Failed to store _local config: {err}");
        }
    }
    config
}

#[derive(Debug, Default, Serialize, Deserialize, Clone)]
pub struct DiscoveryPeer {
    #[serde(default, deserialize_with = "deserialize_string")]
    pub id: String,
    #[serde(default, deserialize_with = "deserialize_string")]
    pub username: String,
    #[serde(default, deserialize_with = "deserialize_string")]
    pub hostname: String,
    #[serde(default, deserialize_with = "deserialize_string")]
    pub platform: String,
    #[serde(default, deserialize_with = "deserialize_bool")]
    pub online: bool,
    #[serde(default, deserialize_with = "deserialize_hashmap_string_string")]
    pub ip_mac: HashMap<String, String>,
}

impl DiscoveryPeer {
    pub fn is_same_peer(&self, other: &DiscoveryPeer) -> bool {
        self.id == other.id && self.username == other.username
    }
}

#[derive(Debug, Default, Serialize, Deserialize, Clone)]
pub struct LanPeers {
    #[serde(default, deserialize_with = "deserialize_vec_discoverypeer")]
    pub peers: Vec<DiscoveryPeer>,
}

impl LanPeers {
    pub fn load() -> LanPeers {
        let _lock = CONFIG.read().unwrap();
        match confy::load_path(Config::file_("_lan_peers")) {
            Ok(peers) => peers,
            Err(err) => {
                log::error!("Failed to load lan peers: {}", err);
                Default::default()
            }
        }
    }

    pub fn store(peers: &[DiscoveryPeer]) {
        let f = LanPeers {
            peers: peers.to_owned(),
        };
        if let Err(err) = store_path(Config::file_("_lan_peers"), f) {
            log::error!("Failed to store lan peers: {}", err);
        }
    }

    pub fn modify_time() -> crate::ResultType<u64> {
        let p = Config::file_("_lan_peers");
        Ok(fs::metadata(p)?
            .modified()?
            .duration_since(SystemTime::UNIX_EPOCH)?
            .as_millis() as _)
    }
}

#[derive(Debug, Default, Serialize, Deserialize, Clone)]
pub struct UserDefaultConfig {
    #[serde(default, deserialize_with = "deserialize_hashmap_string_string")]
    options: HashMap<String, String>,
}

impl UserDefaultConfig {
    fn read(key: &str) -> String {
        let mut cfg = USER_DEFAULT_CONFIG.write().unwrap();
        // we do so, because default config may changed in another process, but we don't sync it
        // but no need to read every time, give a small interval to avoid too many redundant read waste
        if cfg.1.elapsed() > Duration::from_secs(1) {
            *cfg = (Self::load(), Instant::now());
        }
        cfg.0.get(key)
    }

    pub fn load() -> UserDefaultConfig {
        Config::load_::<UserDefaultConfig>("_default")
    }

    #[inline]
    fn store(&self) {
        Config::store_(self, "_default");
    }

    pub fn get(&self, key: &str) -> String {
        match key {
            #[cfg(any(target_os = "android", target_os = "ios"))]
            keys::OPTION_VIEW_STYLE => self.get_string(key, "adaptive", vec!["original"]),
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            keys::OPTION_VIEW_STYLE => self.get_string(key, "original", vec!["adaptive"]),
            keys::OPTION_KEYBOARD_MODE => self.get_string(key, "map", vec!["legacy", "translate"]),
            keys::OPTION_SCROLL_STYLE => {
                self.get_string(key, "scrollauto", vec!["scrolledge", "scrollbar"])
            }
            keys::OPTION_IMAGE_QUALITY => {
                self.get_string(key, "balanced", vec!["best", "low", "custom"])
            }
            keys::OPTION_CODEC_PREFERENCE => {
                self.get_string(key, "auto", vec!["vp8", "vp9", "av1", "h264", "h265"])
            }
            keys::OPTION_CUSTOM_IMAGE_QUALITY => self.get_num_string(key, 50.0, 10.0, 0xFFF as f64),
            keys::OPTION_CUSTOM_FPS => self.get_num_string(key, 30.0, 5.0, 120.0),
            keys::OPTION_FPS_MODE => self.get_string(key, "30", vec!["60", "adaptive"]),
            keys::OPTION_ENABLE_FILE_COPY_PASTE => self.get_string(key, "Y", vec!["", "N"]),
            keys::OPTION_EDGE_SCROLL_EDGE_THICKNESS => self.get_num_string(key, 100, 20, 150),
            keys::OPTION_TRACKPAD_SPEED => self.get_num_string(key, 100, 10, 1000),
            _ => self
                .get_after(key)
                .map(|v| v.to_string())
                .unwrap_or_default(),
        }
    }

    pub fn set(&mut self, key: String, value: String) {
        if !is_option_can_save(
            &OVERWRITE_DISPLAY_SETTINGS,
            &key,
            &DEFAULT_DISPLAY_SETTINGS,
            &value,
        ) {
            if self.options.remove(&key).is_some() {
                self.store();
            }
            return;
        }
        if value.is_empty() {
            self.options.remove(&key);
        } else {
            self.options.insert(key, value);
        }
        self.store();
    }

    #[inline]
    fn get_string(&self, key: &str, default: &str, others: Vec<&str>) -> String {
        match self.get_after(key) {
            Some(option) => {
                if others.contains(&option.as_str()) {
                    option.to_owned()
                } else {
                    default.to_owned()
                }
            }
            None => default.to_owned(),
        }
    }

    #[inline]
    fn get_num_string<T>(&self, key: &str, default: T, min: T, max: T) -> String
    where
        T: ToString + std::str::FromStr + std::cmp::PartialOrd + std::marker::Copy,
    {
        match self.get_after(key) {
            Some(option) => {
                let v: T = option.parse().unwrap_or(default);
                if v >= min && v <= max {
                    v.to_string()
                } else {
                    default.to_string()
                }
            }
            None => default.to_string(),
        }
    }

    fn get_after(&self, k: &str) -> Option<String> {
        get_or(
            &OVERWRITE_DISPLAY_SETTINGS,
            &self.options,
            &DEFAULT_DISPLAY_SETTINGS,
            k,
        )
    }
}

#[derive(Debug, Default, Serialize, Deserialize, Clone)]
pub struct AbPeer {
    #[serde(
        default,
        deserialize_with = "deserialize_string",
        skip_serializing_if = "String::is_empty"
    )]
    pub id: String,
    #[serde(
        default,
        deserialize_with = "deserialize_string",
        skip_serializing_if = "String::is_empty"
    )]
    pub hash: String,
    #[serde(
        default,
        deserialize_with = "deserialize_string",
        skip_serializing_if = "String::is_empty"
    )]
    pub username: String,
    #[serde(
        default,
        deserialize_with = "deserialize_string",
        skip_serializing_if = "String::is_empty"
    )]
    pub hostname: String,
    #[serde(
        default,
        deserialize_with = "deserialize_string",
        skip_serializing_if = "String::is_empty"
    )]
    pub platform: String,
    #[serde(
        default,
        deserialize_with = "deserialize_string",
        skip_serializing_if = "String::is_empty"
    )]
    pub alias: String,
    #[serde(default, deserialize_with = "deserialize_vec_string")]
    pub tags: Vec<String>,
}

#[derive(Debug, Default, Serialize, Deserialize, Clone)]
pub struct AbEntry {
    #[serde(
        default,
        deserialize_with = "deserialize_string",
        skip_serializing_if = "String::is_empty"
    )]
    pub guid: String,
    #[serde(
        default,
        deserialize_with = "deserialize_string",
        skip_serializing_if = "String::is_empty"
    )]
    pub name: String,
    #[serde(default, deserialize_with = "deserialize_vec_abpeer")]
    pub peers: Vec<AbPeer>,
    #[serde(default, deserialize_with = "deserialize_vec_string")]
    pub tags: Vec<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_string",
        skip_serializing_if = "String::is_empty"
    )]
    pub tag_colors: String,
}

impl AbEntry {
    pub fn personal(&self) -> bool {
        self.name == "My address book" || self.name == "Legacy address book"
    }
}

#[derive(Debug, Default, Serialize, Deserialize, Clone)]
pub struct Ab {
    #[serde(
        default,
        deserialize_with = "deserialize_string",
        skip_serializing_if = "String::is_empty"
    )]
    pub access_token: String,
    #[serde(default, deserialize_with = "deserialize_vec_abentry")]
    pub ab_entries: Vec<AbEntry>,
}

impl Ab {
    fn path() -> PathBuf {
        let filename = format!("{}_ab", APP_NAME.read().unwrap().clone());
        Config::path(filename)
    }

    pub fn store(json: String) {
        if let Ok(mut file) = std::fs::File::create(Self::path()) {
            let data = compress(json.as_bytes());
            let max_len = 64 * 1024 * 1024;
            if data.len() > max_len {
                // maxlen of function decompress
                log::error!("ab data too large, {} > {}", data.len(), max_len);
                return;
            }
            if let Ok(data) = symmetric_crypt(&data, true) {
                file.write_all(&data).ok();
            }
        };
    }

    pub fn load() -> Ab {
        if let Ok(mut file) = std::fs::File::open(Self::path()) {
            let mut data = vec![];
            if file.read_to_end(&mut data).is_ok() {
                if let Ok(data) = symmetric_crypt(&data, false) {
                    let data = decompress(&data);
                    if let Ok(ab) = serde_json::from_str::<Ab>(&String::from_utf8_lossy(&data)) {
                        return ab;
                    }
                }
            }
        };
        Self::remove();
        Ab::default()
    }

    pub fn remove() {
        std::fs::remove_file(Self::path()).ok();
    }
}

// use default value when field type is wrong
macro_rules! deserialize_default {
    ($func_name:ident, $return_type:ty) => {
        fn $func_name<'de, D>(deserializer: D) -> Result<$return_type, D::Error>
        where
            D: de::Deserializer<'de>,
        {
            Ok(de::Deserialize::deserialize(deserializer).unwrap_or_default())
        }
    };
}

#[derive(Debug, Default, Serialize, Deserialize, Clone)]
pub struct GroupPeer {
    #[serde(
        default,
        deserialize_with = "deserialize_string",
        skip_serializing_if = "String::is_empty"
    )]
    pub id: String,
    #[serde(
        default,
        deserialize_with = "deserialize_string",
        skip_serializing_if = "String::is_empty"
    )]
    pub username: String,
    #[serde(
        default,
        deserialize_with = "deserialize_string",
        skip_serializing_if = "String::is_empty"
    )]
    pub hostname: String,
    #[serde(
        default,
        deserialize_with = "deserialize_string",
        skip_serializing_if = "String::is_empty"
    )]
    pub platform: String,
    #[serde(
        default,
        deserialize_with = "deserialize_string",
        skip_serializing_if = "String::is_empty"
    )]
    pub login_name: String,
}

#[derive(Debug, Default, Serialize, Deserialize, Clone)]
pub struct GroupUser {
    #[serde(
        default,
        deserialize_with = "deserialize_string",
        skip_serializing_if = "String::is_empty"
    )]
    pub name: String,
    #[serde(
        default,
        deserialize_with = "deserialize_string",
        skip_serializing_if = "String::is_empty"
    )]
    pub display_name: String,
}

#[derive(Debug, Default, Serialize, Deserialize, Clone)]
pub struct DeviceGroup {
    #[serde(
        default,
        deserialize_with = "deserialize_string",
        skip_serializing_if = "String::is_empty"
    )]
    pub name: String,
}

#[derive(Debug, Default, Serialize, Deserialize, Clone)]
pub struct Group {
    #[serde(
        default,
        deserialize_with = "deserialize_string",
        skip_serializing_if = "String::is_empty"
    )]
    pub access_token: String,
    #[serde(default, deserialize_with = "deserialize_vec_groupuser")]
    pub users: Vec<GroupUser>,
    #[serde(default, deserialize_with = "deserialize_vec_grouppeer")]
    pub peers: Vec<GroupPeer>,
    #[serde(default, deserialize_with = "deserialize_vec_devicegroup")]
    pub device_groups: Vec<DeviceGroup>,
}

impl Group {
    fn path() -> PathBuf {
        let filename = format!("{}_group", APP_NAME.read().unwrap().clone());
        Config::path(filename)
    }

    pub fn store(json: String) {
        if let Ok(mut file) = std::fs::File::create(Self::path()) {
            let data = compress(json.as_bytes());
            let max_len = 64 * 1024 * 1024;
            if data.len() > max_len {
                // maxlen of function decompress
                return;
            }
            if let Ok(data) = symmetric_crypt(&data, true) {
                file.write_all(&data).ok();
            }
        };
    }

    pub fn load() -> Self {
        if let Ok(mut file) = std::fs::File::open(Self::path()) {
            let mut data = vec![];
            if file.read_to_end(&mut data).is_ok() {
                if let Ok(data) = symmetric_crypt(&data, false) {
                    let data = decompress(&data);
                    if let Ok(group) = serde_json::from_str::<Self>(&String::from_utf8_lossy(&data))
                    {
                        return group;
                    }
                }
            }
        };
        Self::remove();
        Self::default()
    }

    pub fn remove() {
        std::fs::remove_file(Self::path()).ok();
    }
}

#[derive(Debug, Default, Serialize, Deserialize, Clone)]
pub struct TrustedDevice {
    /// The caller's trust public key (Ed25519), v2 (neodeskapp/neodesk#1298).
    /// A login proves a trusted device with a signature this key checks, so
    /// the ID, name and platform below are for the list only, not proof. An
    /// entry from v1 has no key and so is dropped on the first read.
    #[serde(default)]
    pub key: Bytes,
    pub time: i64,
    pub id: String,
    pub name: String,
    pub platform: String,
}

impl TrustedDevice {
    pub fn outdate(&self) -> bool {
        const DAYS_90: i64 = 90 * 24 * 60 * 60 * 1000;
        self.time + DAYS_90 < crate::get_time()
    }

    /// Whether this entry still belongs in the file: it has a v2 key and is not
    /// outdated. A future-dated one stays (a clock behind must not delete it);
    /// whether it counts now is a separate check (#1298).
    pub fn valid(&self) -> bool {
        !self.key.is_empty() && !self.outdate()
    }

    /// Whether this entry counts now: valid, not dated in the future (a future
    /// time would sit above the floor and survive a password change), and after
    /// the floor (#1298).
    pub fn counts(&self, floor: i64) -> bool {
        self.valid() && self.time <= crate::get_time() && self.time > floor
    }
}

deserialize_default!(deserialize_string, String);
deserialize_default!(deserialize_bool, bool);
deserialize_default!(deserialize_i32, i32);
deserialize_default!(deserialize_vec_u8, Vec<u8>);
deserialize_default!(deserialize_vec_string, Vec<String>);
deserialize_default!(deserialize_vec_i32_string_i32, Vec<(i32, String, i32)>);
deserialize_default!(deserialize_vec_discoverypeer, Vec<DiscoveryPeer>);
deserialize_default!(deserialize_vec_abpeer, Vec<AbPeer>);
deserialize_default!(deserialize_vec_abentry, Vec<AbEntry>);
deserialize_default!(deserialize_vec_groupuser, Vec<GroupUser>);
deserialize_default!(deserialize_vec_grouppeer, Vec<GroupPeer>);
deserialize_default!(deserialize_vec_devicegroup, Vec<DeviceGroup>);
deserialize_default!(deserialize_keypair, KeyPair);
deserialize_default!(deserialize_size, Size);
deserialize_default!(deserialize_hashmap_string_string, HashMap<String, String>);
deserialize_default!(deserialize_hashmap_string_bool,  HashMap<String, bool>);
deserialize_default!(deserialize_hashmap_resolutions, HashMap<String, Resolution>);

#[inline]
fn get_or(
    a: &RwLock<HashMap<String, String>>,
    b: &HashMap<String, String>,
    c: &RwLock<HashMap<String, String>>,
    k: &str,
) -> Option<String> {
    a.read()
        .unwrap()
        .get(k)
        .or(b.get(k))
        .or(c.read().unwrap().get(k))
        .cloned()
}

#[inline]
fn is_option_can_save(
    overwrite: &RwLock<HashMap<String, String>>,
    k: &str,
    defaults: &RwLock<HashMap<String, String>>,
    v: &str,
) -> bool {
    if overwrite.read().unwrap().contains_key(k)
        || defaults.read().unwrap().get(k).map_or(false, |x| x == v)
    {
        return false;
    }
    true
}

#[inline]
pub fn is_permanent_incoming_only() -> bool {
    HARD_SETTINGS
        .read()
        .unwrap()
        .get("conn-type")
        .map_or(false, |x| x == ("incoming"))
}

#[inline]
pub fn is_remote_connection_mode_controlled() -> bool {
    !is_permanent_incoming_only() && is_some_hard_opton("remote-connection-mode")
}

#[inline]
pub fn is_incoming_only() -> bool {
    is_permanent_incoming_only()
        || (is_remote_connection_mode_controlled()
            && LocalConfig::get_connection_mode() == "incoming-only")
}

#[inline]
pub fn connection_mode() -> &'static str {
    if is_incoming_only() {
        "incoming-only"
    } else {
        "normal"
    }
}

#[inline]
pub fn is_outgoing_only() -> bool {
    HARD_SETTINGS
        .read()
        .unwrap()
        .get("conn-type")
        .map_or(false, |x| x == ("outgoing"))
}

#[inline]
fn is_some_hard_opton(name: &str) -> bool {
    HARD_SETTINGS
        .read()
        .unwrap()
        .get(name)
        .map_or(false, |x| x == ("Y"))
}

#[inline]
pub fn is_disable_tcp_listen() -> bool {
    is_some_hard_opton("disable-tcp-listen")
}

#[inline]
pub fn is_disable_settings() -> bool {
    is_some_hard_opton("disable-settings")
}

#[inline]
pub fn is_disable_ab() -> bool {
    is_some_hard_opton("disable-ab")
}

#[inline]
pub fn is_disable_account() -> bool {
    is_some_hard_opton("disable-account")
}

#[inline]
pub fn is_disable_installation() -> bool {
    is_some_hard_opton("disable-installation")
}

// This function must be kept the same as the one in flutter and sciter code.
// flutter: flutter/lib/common.dart -> option2bool()
// sciter: Does not have the function, but it should be kept the same.
pub fn option2bool(option: &str, value: &str) -> bool {
    if option.starts_with("enable-") {
        value != "N"
    } else if option.starts_with("allow-")
        || option == "stop-service"
        || option == keys::OPTION_DIRECT_SERVER
        || option == "force-always-relay"
    {
        value == "Y"
    } else {
        value != "N"
    }
}

pub fn use_ws() -> bool {
    let option = keys::OPTION_ALLOW_WEBSOCKET;
    option2bool(option, &Config::get_option(option))
}

pub fn allow_insecure_tls_fallback() -> bool {
    let option = keys::OPTION_ALLOW_INSECURE_TLS_FALLBACK;
    option2bool(option, &Config::get_option(option))
}

pub mod keys {
    /// The 2FA secret (TOTP), see [`super::SECRET_OPTIONS`].
    pub const OPTION_2FA: &str = "2fa";
    /// The display settings Windows privacy mode changed, to restore them
    /// (see [`super::HOST_OPTIONS`]).
    pub const OPTION_REG_RECOVERY: &str = "reg_recovery";
    pub const OPTION_VIEW_ONLY: &str = "view_only";
    pub const OPTION_SHOW_MONITORS_TOOLBAR: &str = "show_monitors_toolbar";
    pub const OPTION_COLLAPSE_TOOLBAR: &str = "collapse_toolbar";
    pub const OPTION_SHOW_REMOTE_CURSOR: &str = "show_remote_cursor";
    pub const OPTION_FOLLOW_REMOTE_CURSOR: &str = "follow_remote_cursor";
    pub const OPTION_FOLLOW_REMOTE_WINDOW: &str = "follow_remote_window";
    pub const OPTION_ZOOM_CURSOR: &str = "zoom-cursor";
    pub const OPTION_SHOW_QUALITY_MONITOR: &str = "show_quality_monitor";
    pub const OPTION_DISABLE_AUDIO: &str = "disable_audio";
    pub const OPTION_ENABLE_REMOTE_PRINTER: &str = "enable-remote-printer";
    pub const OPTION_ENABLE_FILE_COPY_PASTE: &str = "enable-file-copy-paste";
    pub const OPTION_DISABLE_CLIPBOARD: &str = "disable_clipboard";
    pub const OPTION_LOCK_AFTER_SESSION_END: &str = "lock_after_session_end";
    pub const OPTION_PRIVACY_MODE: &str = "privacy_mode";
    pub const OPTION_TOUCH_MODE: &str = "touch-mode";
    pub const OPTION_I444: &str = "i444";
    pub const OPTION_REVERSE_MOUSE_WHEEL: &str = "reverse_mouse_wheel";
    pub const OPTION_SWAP_LEFT_RIGHT_MOUSE: &str = "swap-left-right-mouse";
    pub const OPTION_DISPLAYS_AS_INDIVIDUAL_WINDOWS: &str = "displays_as_individual_windows";
    pub const OPTION_USE_ALL_MY_DISPLAYS_FOR_THE_REMOTE_SESSION: &str =
        "use_all_my_displays_for_the_remote_session";
    pub const OPTION_VIEW_STYLE: &str = "view_style";
    pub const OPTION_KEYBOARD_MODE: &str = "keyboard_mode";
    pub const OPTION_SCROLL_STYLE: &str = "scroll_style";
    pub const OPTION_EDGE_SCROLL_EDGE_THICKNESS: &str = "edge-scroll-edge-thickness";
    pub const OPTION_IMAGE_QUALITY: &str = "image_quality";
    pub const OPTION_CUSTOM_IMAGE_QUALITY: &str = "custom_image_quality";
    pub const OPTION_CUSTOM_FPS: &str = "custom-fps";
    pub const OPTION_FPS_MODE: &str = "fps-mode";
    pub const OPTION_CODEC_PREFERENCE: &str = "codec-preference";
    pub const OPTION_SYNC_INIT_CLIPBOARD: &str = "sync-init-clipboard";
    pub const OPTION_THEME: &str = "theme";
    pub const OPTION_LANGUAGE: &str = "lang";
    pub const OPTION_REMOTE_MENUBAR_DRAG_LEFT: &str = "remote-menubar-drag-left";
    pub const OPTION_REMOTE_MENUBAR_DRAG_RIGHT: &str = "remote-menubar-drag-right";
    pub const OPTION_HIDE_AB_TAGS_PANEL: &str = "hideAbTagsPanel";
    pub const OPTION_ENABLE_CONFIRM_CLOSING_TABS: &str = "enable-confirm-closing-tabs";
    pub const OPTION_ENABLE_OPEN_NEW_CONNECTIONS_IN_TABS: &str =
        "enable-open-new-connections-in-tabs";
    pub const OPTION_TEXTURE_RENDER: &str = "use-texture-render";
    // Internal health record written by the texture-render watchdog/probe;
    // "failed-*" flips the texture-render default to opt-in on this machine.
    pub const OPTION_TEXTURE_RENDER_HEALTH: &str = "texture-render-health";
    pub const OPTION_ALLOW_D3D_RENDER: &str = "allow-d3d-render";
    pub const OPTION_ENABLE_CHECK_UPDATE: &str = "enable-check-update";
    pub const OPTION_ALLOW_AUTO_UPDATE: &str = "allow-auto-update";
    /// NeoDesk Headless installs updates by itself: only with "Y", so unset is off.
    pub const OPTION_ALLOW_HEADLESS_AUTO_UPDATE: &str = "allow-headless-auto-update";
    pub const OPTION_SYNC_AB_WITH_RECENT_SESSIONS: &str = "sync-ab-with-recent-sessions";
    pub const OPTION_SYNC_AB_TAGS: &str = "sync-ab-tags";
    pub const OPTION_FILTER_AB_BY_INTERSECTION: &str = "filter-ab-by-intersection";
    pub const OPTION_ACCESS_MODE: &str = "access-mode";
    pub const OPTION_ENABLE_KEYBOARD: &str = "enable-keyboard";
    pub const OPTION_ENABLE_CLIPBOARD: &str = "enable-clipboard";
    pub const OPTION_ENABLE_FILE_TRANSFER: &str = "enable-file-transfer";
    pub const OPTION_ENABLE_CAMERA: &str = "enable-camera";
    pub const OPTION_ENABLE_TERMINAL: &str = "enable-terminal";
    pub const OPTION_TERMINAL_PERSISTENT: &str = "terminal-persistent";
    pub const OPTION_ENABLE_AUDIO: &str = "enable-audio";
    pub const OPTION_ENABLE_TUNNEL: &str = "enable-tunnel";
    pub const OPTION_ENABLE_REMOTE_RESTART: &str = "enable-remote-restart";
    pub const OPTION_ENABLE_RECORD_SESSION: &str = "enable-record-session";
    pub const OPTION_ENABLE_BLOCK_INPUT: &str = "enable-block-input";
    pub const OPTION_ENABLE_PRIVACY_MODE: &str = "enable-privacy-mode";
    pub const OPTION_ENABLE_PERM_CHANGE_IN_ACCEPT_WINDOW: &str =
        "enable-perm-change-in-accept-window";
    pub const OPTION_ALLOW_SCOPE_VIOLATION_CLOSE: &str = "allow-scope-violation-close";
    pub const OPTION_ALLOW_SCOPE_VIOLATION_ALARM: &str = "allow-scope-violation-alarm";
    pub const OPTION_ALLOW_REMOTE_CONFIG_MODIFICATION: &str = "allow-remote-config-modification";
    pub const OPTION_ALLOW_NUMERNIC_ONE_TIME_PASSWORD: &str = "allow-numeric-one-time-password";
    pub const OPTION_ENABLE_LAN_DISCOVERY: &str = "enable-lan-discovery";
    pub const OPTION_DIRECT_SERVER: &str = "direct-server";
    pub const OPTION_DIRECT_ACCESS_PORT: &str = "direct-access-port";
    pub const OPTION_WHITELIST: &str = "whitelist";
    pub const OPTION_ID_WHITELIST: &str = "id-whitelist";
    pub const OPTION_ALLOW_AUTO_DISCONNECT: &str = "allow-auto-disconnect";
    pub const OPTION_AUTO_DISCONNECT_TIMEOUT: &str = "auto-disconnect-timeout";
    pub const OPTION_ALLOW_ONLY_CONN_WINDOW_OPEN: &str = "allow-only-conn-window-open";
    pub const OPTION_ALLOW_AUTO_RECORD_INCOMING: &str = "allow-auto-record-incoming";
    pub const OPTION_ALLOW_AUTO_RECORD_OUTGOING: &str = "allow-auto-record-outgoing";
    pub const OPTION_HIDE_RECORDING_BUTTON: &str = "hide-recording-button";
    pub const OPTION_WINDOWS_SERVICE_VIDEO_SAVE_DIRECTORY: &str =
        "windows-service-video-save-directory";
    pub const OPTION_VIDEO_SAVE_DIRECTORY: &str = "video-save-directory";
    pub const OPTION_BRANDING_COMPANY_NAME: &str = "branding-company-name";
    pub const OPTION_BRANDING_PHONE: &str = "branding-phone";
    pub const OPTION_BRANDING_EMAIL: &str = "branding-email";
    pub const OPTION_BRANDING_WEBSITE: &str = "branding-website";
    pub const OPTION_BRANDING_LOGO: &str = "branding-logo";
    pub const OPTION_ENABLE_ABR: &str = "enable-abr";
    pub const OPTION_ALLOW_REMOVE_WALLPAPER: &str = "allow-remove-wallpaper";
    pub const OPTION_ALLOW_ALWAYS_SOFTWARE_RENDER: &str = "allow-always-software-render";
    pub const OPTION_ENABLE_HWCODEC: &str = "enable-hwcodec";
    pub const OPTION_APPROVE_MODE: &str = "approve-mode";
    pub const OPTION_VERIFICATION_METHOD: &str = "verification-method";
    pub const OPTION_TEMPORARY_PASSWORD_LENGTH: &str = "temporary-password-length";
    pub const OPTION_CUSTOM_RENDEZVOUS_SERVER: &str = "custom-rendezvous-server";
    pub const OPTION_API_SERVER: &str = "api-server";
    pub const OPTION_KEY: &str = "key";
    pub const OPTION_ALLOW_WEBSOCKET: &str = "allow-websocket";
    pub const OPTION_PRESET_ADDRESS_BOOK_NAME: &str = "preset-address-book-name";
    pub const OPTION_PRESET_ADDRESS_BOOK_TAG: &str = "preset-address-book-tag";
    pub const OPTION_PRESET_ADDRESS_BOOK_ALIAS: &str = "preset-address-book-alias";
    pub const OPTION_PRESET_ADDRESS_BOOK_PASSWORD: &str = "preset-address-book-password";
    pub const OPTION_PRESET_ADDRESS_BOOK_NOTE: &str = "preset-address-book-note";
    pub const OPTION_PRESET_DEVICE_USERNAME: &str = "preset-device-username";
    pub const OPTION_PRESET_DEVICE_NAME: &str = "preset-device-name";
    pub const OPTION_PRESET_NOTE: &str = "preset-note";
    pub const OPTION_ENABLE_DIRECTX_CAPTURE: &str = "enable-directx-capture";
    pub const OPTION_ENABLE_ANDROID_SOFTWARE_ENCODING_HALF_SCALE: &str =
        "enable-android-software-encoding-half-scale";
    pub const OPTION_ENABLE_TRUSTED_DEVICES: &str = "enable-trusted-devices";
    pub const OPTION_AV1_TEST: &str = "av1-test";
    pub const OPTION_TRACKPAD_SPEED: &str = "trackpad-speed";
    pub const OPTION_REGISTER_DEVICE: &str = "register-device";
    pub const OPTION_RELAY_SERVER: &str = "relay-server";
    pub const OPTION_ICE_SERVERS: &str = "ice-servers";
    /// Maximum number of files allowed during a single file transfer request.
    ///
    /// Key: `file-transfer-max-files`.
    /// Unit: number of files (not bytes).
    ///
    /// Behaviour:
    /// - If set to a positive integer N, at most N files are allowed.
    /// - If set to 0, a safe built-in default is used (see DEFAULT_MAX_VALIDATED_FILES).
    /// - If unset, negative, or non-integer, no explicit limit is enforced for backward compatibility.
    pub const OPTION_FILE_TRANSFER_MAX_FILES: &str = "file-transfer-max-files";
    pub const OPTION_DISABLE_UDP: &str = "disable-udp";
    pub const OPTION_ALLOW_INSECURE_TLS_FALLBACK: &str = "allow-insecure-tls-fallback";
    pub const OPTION_SHOW_VIRTUAL_MOUSE: &str = "show-virtual-mouse";
    // joystick is the virtual mouse.
    // So `OPTION_SHOW_VIRTUAL_MOUSE` should also be set if `OPTION_SHOW_VIRTUAL_JOYSTICK` is set.
    pub const OPTION_SHOW_VIRTUAL_JOYSTICK: &str = "show-virtual-joystick";
    pub const OPTION_ENABLE_FLUTTER_HTTP_ON_RUST: &str = "enable-flutter-http-on-rust";
    pub const OPTION_ALLOW_ASK_FOR_NOTE: &str = "allow-ask-for-note";

    // built-in options
    pub const OPTION_DISPLAY_NAME: &str = "display-name";
    pub const OPTION_AVATAR: &str = "avatar";
    pub const OPTION_PRESET_DEVICE_GROUP_NAME: &str = "preset-device-group-name";
    pub const OPTION_PRESET_USERNAME: &str = "preset-user-name";
    pub const OPTION_PRESET_STRATEGY_NAME: &str = "preset-strategy-name";
    pub const OPTION_REMOVE_PRESET_PASSWORD_WARNING: &str = "remove-preset-password-warning";
    pub const OPTION_HIDE_GENERAL_SETTINGS: &str = "hide-general-settings";
    pub const OPTION_HIDE_SECURITY_SETTINGS: &str = "hide-security-settings";
    pub const OPTION_HIDE_NETWORK_SETTINGS: &str = "hide-network-settings";
    pub const OPTION_HIDE_SERVER_SETTINGS: &str = "hide-server-settings";
    pub const OPTION_HIDE_PROXY_SETTINGS: &str = "hide-proxy-settings";
    pub const OPTION_HIDE_REMOTE_PRINTER_SETTINGS: &str = "hide-remote-printer-settings";
    pub const OPTION_HIDE_WEBSOCKET_SETTINGS: &str = "hide-websocket-settings";
    pub const OPTION_HIDE_STOP_SERVICE: &str = "hide-stop-service";
    pub const OPTION_ALLOW_COMMAND_LINE_SETTINGS_WHEN_SETTINGS_DISABLED: &str =
        "allow-command-line-settings-when-settings-disabled";

    // Connection punch-through options
    pub const OPTION_ENABLE_UDP_PUNCH: &str = "enable-udp-punch";
    pub const OPTION_ENABLE_IPV6_PUNCH: &str = "enable-ipv6-punch";
    pub const OPTION_HIDE_USERNAME_ON_CARD: &str = "hide-username-on-card";
    pub const OPTION_HIDE_HELP_CARDS: &str = "hide-help-cards";
    pub const OPTION_DEFAULT_CONNECT_PASSWORD: &str = "default-connect-password";
    pub const OPTION_HIDE_TRAY: &str = "hide-tray";
    pub const OPTION_ONE_WAY_CLIPBOARD_REDIRECTION: &str = "one-way-clipboard-redirection";
    pub const OPTION_ALLOW_LOGON_SCREEN_PASSWORD: &str = "allow-logon-screen-password";
    pub const OPTION_ALLOW_DEEP_LINK_PASSWORD: &str = "allow-deep-link-password";
    pub const OPTION_ALLOW_DEEP_LINK_SERVER_SETTINGS: &str = "allow-deep-link-server-settings";
    pub const OPTION_ONE_WAY_FILE_TRANSFER: &str = "one-way-file-transfer";
    pub const OPTION_ALLOW_HTTPS_21114: &str = "allow-https-21114";
    pub const OPTION_USE_RAW_TCP_FOR_API: &str = "use-raw-tcp-for-api";
    pub const OPTION_ALLOW_HOSTNAME_AS_ID: &str = "allow-hostname-as-id";
    pub const OPTION_HIDE_POWERED_BY_ME: &str = "hide-powered-by-me";
    pub const OPTION_MAIN_WINDOW_ALWAYS_ON_TOP: &str = "main-window-always-on-top";
    pub const OPTION_DISABLE_CHANGE_PERMANENT_PASSWORD: &str = "disable-change-permanent-password";
    pub const OPTION_DISABLE_CHANGE_ID: &str = "disable-change-id";
    pub const OPTION_DISABLE_UNLOCK_PIN: &str = "disable-unlock-pin";

    // flutter local options
    pub const OPTION_FLUTTER_REMOTE_MENUBAR_STATE: &str = "remoteMenubarState";
    pub const OPTION_FLUTTER_PEER_SORTING: &str = "peer-sorting";
    pub const OPTION_FLUTTER_PEER_TAB_INDEX: &str = "peer-tab-index";
    pub const OPTION_FLUTTER_PEER_TAB_ORDER: &str = "peer-tab-order";
    pub const OPTION_FLUTTER_PEER_TAB_VISIBLE: &str = "peer-tab-visible";
    pub const OPTION_FLUTTER_PEER_CARD_UI_TYLE: &str = "peer-card-ui-type";
    pub const OPTION_FLUTTER_CURRENT_AB_NAME: &str = "current-ab-name";
    pub const OPTION_ALLOW_REMOTE_CM_MODIFICATION: &str = "allow-remote-cm-modification";

    pub const OPTION_PRINTER_INCOMING_JOB_ACTION: &str = "printer-incomming-job-action";
    pub const OPTION_PRINTER_ALLOW_AUTO_PRINT: &str = "allow-printer-auto-print";
    pub const OPTION_PRINTER_SELECTED_NAME: &str = "printer-selected-name";

    // android floating window options
    pub const OPTION_DISABLE_FLOATING_WINDOW: &str = "disable-floating-window";
    pub const OPTION_FLOATING_WINDOW_SIZE: &str = "floating-window-size";
    pub const OPTION_FLOATING_WINDOW_UNTOUCHABLE: &str = "floating-window-untouchable";
    pub const OPTION_FLOATING_WINDOW_TRANSPARENCY: &str = "floating-window-transparency";
    pub const OPTION_FLOATING_WINDOW_SVG: &str = "floating-window-svg";

    // android keep screen on
    pub const OPTION_KEEP_SCREEN_ON: &str = "keep-screen-on";

    // Server-side: keep host system awake during incoming sessions (Security setting)
    pub const OPTION_KEEP_AWAKE_DURING_INCOMING_SESSIONS: &str =
        "keep-awake-during-incoming-sessions";

    // Client-side: keep client system awake during outgoing sessions (General setting)
    pub const OPTION_KEEP_AWAKE_DURING_OUTGOING_SESSIONS: &str =
        "keep-awake-during-outgoing-sessions";

    pub const OPTION_DISABLE_GROUP_PANEL: &str = "disable-group-panel";
    pub const OPTION_DISABLE_DISCOVERY_PANEL: &str = "disable-discovery-panel";
    pub const OPTION_PRE_ELEVATE_SERVICE: &str = "pre-elevate-service";

    // proxy settings
    // The following options are not real keys, they are just used for custom client advanced settings.
    // The real keys are in Config2::socks.
    pub const OPTION_PROXY_URL: &str = "proxy-url";
    pub const OPTION_PROXY_USERNAME: &str = "proxy-username";
    pub const OPTION_PROXY_PASSWORD: &str = "proxy-password";

    // DEFAULT_DISPLAY_SETTINGS, OVERWRITE_DISPLAY_SETTINGS
    pub const KEYS_DISPLAY_SETTINGS: &[&str] = &[
        OPTION_VIEW_ONLY,
        OPTION_SHOW_MONITORS_TOOLBAR,
        OPTION_COLLAPSE_TOOLBAR,
        OPTION_SHOW_REMOTE_CURSOR,
        OPTION_FOLLOW_REMOTE_CURSOR,
        OPTION_FOLLOW_REMOTE_WINDOW,
        OPTION_ZOOM_CURSOR,
        OPTION_SHOW_QUALITY_MONITOR,
        OPTION_DISABLE_AUDIO,
        OPTION_ENABLE_FILE_COPY_PASTE,
        OPTION_DISABLE_CLIPBOARD,
        OPTION_LOCK_AFTER_SESSION_END,
        OPTION_PRIVACY_MODE,
        OPTION_TOUCH_MODE,
        OPTION_I444,
        OPTION_REVERSE_MOUSE_WHEEL,
        OPTION_SWAP_LEFT_RIGHT_MOUSE,
        OPTION_DISPLAYS_AS_INDIVIDUAL_WINDOWS,
        OPTION_USE_ALL_MY_DISPLAYS_FOR_THE_REMOTE_SESSION,
        OPTION_VIEW_STYLE,
        OPTION_KEYBOARD_MODE,
        OPTION_TERMINAL_PERSISTENT,
        OPTION_SCROLL_STYLE,
        OPTION_EDGE_SCROLL_EDGE_THICKNESS,
        OPTION_IMAGE_QUALITY,
        OPTION_CUSTOM_IMAGE_QUALITY,
        OPTION_CUSTOM_FPS,
        OPTION_FPS_MODE,
        OPTION_CODEC_PREFERENCE,
        OPTION_SYNC_INIT_CLIPBOARD,
        OPTION_TRACKPAD_SPEED,
    ];
    // DEFAULT_LOCAL_SETTINGS, OVERWRITE_LOCAL_SETTINGS
    pub const KEYS_LOCAL_SETTINGS: &[&str] = &[
        OPTION_THEME,
        OPTION_LANGUAGE,
        OPTION_ENABLE_CONFIRM_CLOSING_TABS,
        OPTION_ENABLE_OPEN_NEW_CONNECTIONS_IN_TABS,
        OPTION_TEXTURE_RENDER,
        OPTION_ALLOW_D3D_RENDER,
        OPTION_SYNC_AB_WITH_RECENT_SESSIONS,
        OPTION_SYNC_AB_TAGS,
        OPTION_FILTER_AB_BY_INTERSECTION,
        OPTION_REMOTE_MENUBAR_DRAG_LEFT,
        OPTION_REMOTE_MENUBAR_DRAG_RIGHT,
        OPTION_HIDE_AB_TAGS_PANEL,
        OPTION_FLUTTER_REMOTE_MENUBAR_STATE,
        OPTION_FLUTTER_PEER_SORTING,
        OPTION_FLUTTER_PEER_TAB_INDEX,
        OPTION_FLUTTER_PEER_TAB_ORDER,
        OPTION_FLUTTER_PEER_TAB_VISIBLE,
        OPTION_FLUTTER_PEER_CARD_UI_TYLE,
        OPTION_FLUTTER_CURRENT_AB_NAME,
        OPTION_DISABLE_FLOATING_WINDOW,
        OPTION_FLOATING_WINDOW_SIZE,
        OPTION_FLOATING_WINDOW_UNTOUCHABLE,
        OPTION_FLOATING_WINDOW_TRANSPARENCY,
        OPTION_FLOATING_WINDOW_SVG,
        OPTION_KEEP_SCREEN_ON,
        // Client-side: keep client system awake during outgoing sessions (General setting)
        OPTION_KEEP_AWAKE_DURING_OUTGOING_SESSIONS,
        OPTION_DISABLE_GROUP_PANEL,
        OPTION_DISABLE_DISCOVERY_PANEL,
        OPTION_PRE_ELEVATE_SERVICE,
        OPTION_ALLOW_REMOTE_CM_MODIFICATION,
        OPTION_ALLOW_AUTO_RECORD_OUTGOING,
        OPTION_HIDE_RECORDING_BUTTON,
        OPTION_VIDEO_SAVE_DIRECTORY,
        OPTION_BRANDING_COMPANY_NAME,
        OPTION_BRANDING_PHONE,
        OPTION_BRANDING_EMAIL,
        OPTION_BRANDING_WEBSITE,
        OPTION_BRANDING_LOGO,
        OPTION_ENABLE_UDP_PUNCH,
        OPTION_ENABLE_IPV6_PUNCH,
        OPTION_TOUCH_MODE,
        OPTION_SHOW_VIRTUAL_MOUSE,
        OPTION_SHOW_VIRTUAL_JOYSTICK,
        OPTION_ENABLE_FLUTTER_HTTP_ON_RUST,
        OPTION_ALLOW_ASK_FOR_NOTE,
    ];
    // DEFAULT_SETTINGS, OVERWRITE_SETTINGS
    pub const KEYS_SETTINGS: &[&str] = &[
        OPTION_ACCESS_MODE,
        OPTION_ENABLE_KEYBOARD,
        OPTION_ENABLE_CLIPBOARD,
        OPTION_ENABLE_FILE_TRANSFER,
        OPTION_ENABLE_CAMERA,
        OPTION_ENABLE_TERMINAL,
        OPTION_ENABLE_REMOTE_PRINTER,
        OPTION_ENABLE_AUDIO,
        OPTION_ENABLE_TUNNEL,
        OPTION_ENABLE_REMOTE_RESTART,
        OPTION_ENABLE_RECORD_SESSION,
        OPTION_ENABLE_BLOCK_INPUT,
        OPTION_ENABLE_PRIVACY_MODE,
        OPTION_ALLOW_SCOPE_VIOLATION_CLOSE,
        OPTION_ALLOW_SCOPE_VIOLATION_ALARM,
        OPTION_ALLOW_REMOTE_CONFIG_MODIFICATION,
        OPTION_ALLOW_NUMERNIC_ONE_TIME_PASSWORD,
        OPTION_ENABLE_LAN_DISCOVERY,
        OPTION_DIRECT_SERVER,
        OPTION_DIRECT_ACCESS_PORT,
        OPTION_WHITELIST,
        OPTION_ID_WHITELIST,
        OPTION_ALLOW_AUTO_DISCONNECT,
        OPTION_AUTO_DISCONNECT_TIMEOUT,
        OPTION_ALLOW_ONLY_CONN_WINDOW_OPEN,
        OPTION_ALLOW_AUTO_RECORD_INCOMING,
        OPTION_WINDOWS_SERVICE_VIDEO_SAVE_DIRECTORY,
        OPTION_ENABLE_ABR,
        OPTION_ALLOW_REMOVE_WALLPAPER,
        OPTION_ALLOW_ALWAYS_SOFTWARE_RENDER,
        OPTION_ENABLE_HWCODEC,
        OPTION_APPROVE_MODE,
        OPTION_VERIFICATION_METHOD,
        OPTION_TEMPORARY_PASSWORD_LENGTH,
        OPTION_PROXY_URL,
        OPTION_PROXY_USERNAME,
        OPTION_PROXY_PASSWORD,
        OPTION_CUSTOM_RENDEZVOUS_SERVER,
        OPTION_API_SERVER,
        OPTION_KEY,
        OPTION_ALLOW_WEBSOCKET,
        OPTION_PRESET_ADDRESS_BOOK_NAME,
        OPTION_PRESET_ADDRESS_BOOK_TAG,
        OPTION_PRESET_ADDRESS_BOOK_ALIAS,
        OPTION_PRESET_ADDRESS_BOOK_PASSWORD,
        OPTION_PRESET_ADDRESS_BOOK_NOTE,
        OPTION_PRESET_DEVICE_USERNAME,
        OPTION_PRESET_DEVICE_NAME,
        OPTION_PRESET_NOTE,
        OPTION_ENABLE_DIRECTX_CAPTURE,
        OPTION_ENABLE_ANDROID_SOFTWARE_ENCODING_HALF_SCALE,
        OPTION_ENABLE_TRUSTED_DEVICES,
        OPTION_RELAY_SERVER,
        OPTION_ICE_SERVERS,
        OPTION_DISABLE_UDP,
        OPTION_ALLOW_INSECURE_TLS_FALLBACK,
        OPTION_KEEP_AWAKE_DURING_INCOMING_SESSIONS,
        OPTION_ALLOW_AUTO_UPDATE,
        OPTION_ALLOW_HEADLESS_AUTO_UPDATE,
    ];

    // BUILDIN_SETTINGS
    pub const KEYS_BUILDIN_SETTINGS: &[&str] = &[
        OPTION_DISPLAY_NAME,
        OPTION_AVATAR,
        OPTION_PRESET_DEVICE_GROUP_NAME,
        OPTION_PRESET_USERNAME,
        OPTION_PRESET_STRATEGY_NAME,
        OPTION_REMOVE_PRESET_PASSWORD_WARNING,
        OPTION_HIDE_GENERAL_SETTINGS,
        OPTION_HIDE_SECURITY_SETTINGS,
        OPTION_HIDE_NETWORK_SETTINGS,
        OPTION_HIDE_SERVER_SETTINGS,
        OPTION_HIDE_PROXY_SETTINGS,
        OPTION_HIDE_REMOTE_PRINTER_SETTINGS,
        OPTION_HIDE_WEBSOCKET_SETTINGS,
        OPTION_HIDE_STOP_SERVICE,
        OPTION_HIDE_USERNAME_ON_CARD,
        OPTION_HIDE_HELP_CARDS,
        OPTION_DEFAULT_CONNECT_PASSWORD,
        OPTION_HIDE_TRAY,
        OPTION_ONE_WAY_CLIPBOARD_REDIRECTION,
        OPTION_ALLOW_LOGON_SCREEN_PASSWORD,
        OPTION_ALLOW_DEEP_LINK_PASSWORD,
        OPTION_ALLOW_DEEP_LINK_SERVER_SETTINGS,
        OPTION_ONE_WAY_FILE_TRANSFER,
        OPTION_ALLOW_HTTPS_21114,
        OPTION_ALLOW_HOSTNAME_AS_ID,
        OPTION_REGISTER_DEVICE,
        OPTION_HIDE_POWERED_BY_ME,
        OPTION_MAIN_WINDOW_ALWAYS_ON_TOP,
        OPTION_FILE_TRANSFER_MAX_FILES,
        OPTION_DISABLE_CHANGE_PERMANENT_PASSWORD,
        OPTION_DISABLE_CHANGE_ID,
        OPTION_DISABLE_UNLOCK_PIN,
        OPTION_USE_RAW_TCP_FOR_API,
        OPTION_ENABLE_PERM_CHANGE_IN_ACCEPT_WINDOW,
        OPTION_ALLOW_COMMAND_LINE_SETTINGS_WHEN_SETTINGS_DISABLED,
    ];
}

pub fn common_load<
    T: serde::Serialize + serde::de::DeserializeOwned + Default + std::fmt::Debug,
>(
    suffix: &str,
) -> T {
    Config::load_::<T>(suffix)
}

pub fn common_store<T: serde::Serialize>(config: &T, suffix: &str) {
    Config::store_(config, suffix);
}

#[derive(Debug, Default, Serialize, Deserialize, Clone)]
pub struct Status {
    #[serde(default, deserialize_with = "deserialize_hashmap_string_string")]
    values: HashMap<String, String>,
}

impl Status {
    fn load() -> Status {
        Config::load_::<Status>("_status")
    }

    fn store(&self) {
        Config::store_(self, "_status");
    }

    pub fn get(k: &str) -> String {
        STATUS
            .read()
            .unwrap()
            .values
            .get(k)
            .cloned()
            .unwrap_or_default()
    }

    pub fn set(k: &str, v: String) {
        if Self::get(k) == v {
            return;
        }

        let mut st = STATUS.write().unwrap();
        st.values.insert(k.to_owned(), v);
        st.store();
    }
}

#[cfg(test)]
pub(crate) mod tests {
    /// Trusted devices v2 (neodeskapp/neodesk#1298): an entry counts only with
    /// a key and inside 90 days. A v1 entry (no key) and an expired one do not,
    /// and removing by key takes an entry out.
    #[test]
    fn a_trusted_device_counts_only_with_a_key_inside_90_days() {
        let _lock = config_state_test_lock();
        // A fresh config2 (floor 0, empty list) and an empty read cache, so the
        // past-dated entries below count without the floor getting in the way.
        let _state2 = Config2StateGuard::new(Config2::default());
        *TRUSTED_DEVICES.write().unwrap() = Default::default();
        let now = crate::get_time();
        let dev = |k: u8, id: &str, name: &str, time: i64| TrustedDevice {
            name: name.into(),
            ..trusted_test_device(k, id, time)
        };

        // A fresh v2 entry is found by its id and key; a v1 (no key), an
        // expired one and one dated in the future are dropped and never found.
        Config::add_trusted_device(dev(1, "a", "alice", now - 1000));
        assert_eq!(
            Config::trusted_device_key_match("a", &[1u8; 32]),
            Some(Bytes::from(vec![1u8; 32]))
        );
        Config::add_trusted_device(TrustedDevice {
            key: Bytes::new(),
            ..dev(0, "v1", "x", now - 1000)
        });
        Config::add_trusted_device(dev(9, "old", "x", now - 91 * 24 * 60 * 60 * 1000));
        Config::add_trusted_device(dev(8, "future", "x", now + 60 * 60 * 1000));
        assert!(
            Config::get_trusted_devices().iter().all(|d| d.id != "v1"),
            "a v1 entry without a key is dropped"
        );
        assert_eq!(
            Config::trusted_device_key_match("old", &[9u8; 32]),
            None,
            "an entry past 90 days"
        );
        assert_eq!(
            Config::trusted_device_key_match("future", &[8u8; 32]),
            None,
            "an entry dated in the future"
        );

        // Two accounts (two names) on one computer keep both, and a login
        // matches the key it sent, not just any of the id's keys.
        Config::add_trusted_device(dev(2, "a", "bob", now - 1000));
        assert_eq!(Config::get_trusted_devices().iter().filter(|d| d.id == "a").count(), 2);
        assert_eq!(
            Config::trusted_device_key_match("a", &[2u8; 32]),
            Some(Bytes::from(vec![2u8; 32]))
        );
        assert_eq!(Config::trusted_device_key_match("a", &[7u8; 32]), None, "a key never trusted");

        // The same account trusting again with a new key replaces its row, it
        // does not add a second: alice's key becomes 3, bob's stays.
        Config::add_trusted_device(dev(3, "a", "alice", now - 900));
        let alice: Vec<u8> = Config::get_trusted_devices()
            .into_iter()
            .filter(|d| d.id == "a" && d.name == "alice")
            .map(|d| d.key[0])
            .collect();
        assert_eq!(alice, vec![3], "one row per account, its key replaced");
        assert_eq!(Config::get_trusted_devices().iter().filter(|d| d.id == "a").count(), 2);

        // At most ten accounts per id; the oldest goes. alice (now-900) and
        // bob (now-1000) are the oldest, so adding ten newer names drops them.
        for k in 10u8..20 {
            Config::add_trusted_device(dev(k, "a", &format!("n{k}"), now - 800 + k as i64));
        }
        assert_eq!(
            Config::get_trusted_devices().iter().filter(|d| d.id == "a").count(),
            Config::MAX_TRUSTED_PER_ID
        );
        assert!(
            Config::trusted_device_key_match("a", &[3u8; 32]).is_none(),
            "the oldest account is dropped"
        );
        assert!(
            Config::trusted_device_key_match("a", &[19u8; 32]).is_some(),
            "the newest account is kept"
        );

        // A different id is independent, and remove by key takes only that one.
        Config::add_trusted_device(dev(1, "b", "alice", now - 1000));
        assert_eq!(
            Config::trusted_device_key_match("b", &[1u8; 32]),
            Some(Bytes::from(vec![1u8; 32]))
        );
        Config::remove_trusted_devices(&vec![Bytes::from(vec![1u8; 32])]);
        assert_eq!(Config::trusted_device_key_match("b", &[1u8; 32]), None, "removed by key");
    }

    /// A trusted-devices list stored the way set_trusted_devices does, so
    /// get_trusted_devices reads it; a plain-text list would be ignored (#1298).
    fn encrypted_listing(ds: &[TrustedDevice]) -> String {
        encrypt_str_or_original(
            &serde_json::to_string(ds).unwrap(),
            PASSWORD_ENC_VERSION,
            1024 * 1024,
        )
    }

    // The trusted-devices list never crosses between processes: each keeps its
    // own, whichever way a config2 is taken, so no process can plant a trust in
    // another's. Only the floor crosses. #1298.
    #[test]
    fn each_process_keeps_its_own_trusted_list() {
        let _lock = config_state_test_lock();
        let _state2 = Config2StateGuard::new(Config2::default());
        *TRUSTED_DEVICES.write().unwrap() = Default::default();
        let now = crate::get_time();

        // This process trusts A. A config2 arriving from another process carries
        // a different, encrypted list (B). Whichever way it is taken, this
        // process keeps A and never takes B.
        for take in [
            Config2::set_from_user_server as fn(Config2) -> bool,
            Config2::set_from_other_process,
        ] {
            Config::set_trusted_devices(vec![trusted_test_device(1, "a", now - 1000)]);
            let mut incoming = Config2::get();
            incoming.trusted_devices = encrypted_listing(&[trusted_test_device(2, "b", now - 1000)]);
            take(incoming);
            assert!(
                Config::trusted_device_key_match("a", &[1u8; 32]).is_some(),
                "keeps its own list"
            );
            assert!(
                Config::trusted_device_key_match("b", &[2u8; 32]).is_none(),
                "never takes the other process's list"
            );
        }
    }

    // A password change on one side raises the floor; the floor crosses on the
    // next sync and ends the other side's older trusts, though the list itself
    // never crosses. #1298.
    #[test]
    fn the_floor_crosses_and_ends_the_other_sides_older_trusts() {
        let _lock = config_state_test_lock();
        let _state2 = Config2StateGuard::new(Config2::default());
        *TRUSTED_DEVICES.write().unwrap() = Default::default();
        let now = crate::get_time();

        // This side trusts A, given before any password change.
        Config::set_trusted_devices(vec![trusted_test_device(1, "a", now - 10_000)]);
        assert!(Config::trusted_device_key_match("a", &[1u8; 32]).is_some());

        // The other side changed its permanent password: its floor is now, and
        // its config2 arrives (its own list carried too). The floor crosses,
        // the list does not.
        let mut from_other = Config2::get();
        from_other.trusted_floor = now;
        from_other.trusted_devices = encrypted_listing(&[trusted_test_device(2, "b", now - 500)]);
        Config2::set_from_other_process(from_other);
        assert!(
            Config::trusted_device_key_match("a", &[1u8; 32]).is_none(),
            "a trust from before the other side's password change stops counting"
        );
        assert!(
            Config::trusted_device_key_match("b", &[2u8; 32]).is_none(),
            "and the other side's list still never crosses"
        );
    }

    // At the person's process start, set_service_config keeps the person's own
    // stored list and takes the later floor (its own stored one loaded first),
    // so the service's list never replaces it and a higher floor is not lost.
    // #1298.
    #[test]
    fn set_service_config_keeps_the_list_and_takes_the_later_floor() {
        let _lock = config_state_test_lock();
        let _file = ConfigFileRestoreGuard::new(Config::file());
        let _file2 = ConfigFileRestoreGuard::new(Config2::file());
        let _key = KeyPairCacheGuard::new();
        let _state = ConfigStateTestGuard::new(Config::default(), HashMap::new());
        let _state2 = Config2StateGuard::new(Config2::default());
        let _mode = ClearMemoryMode;
        *TRUSTED_DEVICES.write().unwrap() = Default::default();
        let now = crate::get_time();

        // The person's own stored config2: a trust A and a floor F1, both on
        // disk. A is above F1, so it counts.
        Config::set_trusted_devices(vec![trusted_test_device(1, "a", now - 10)]);
        Config::raise_trusted_floor(now - 1000);
        assert!(Config::trusted_device_key_match("a", &[1u8; 32]).is_some());

        // A service snapshot with a key, a different list B and an older floor.
        let mut config = Config::default();
        config.key_pair = test_key_pair();
        let mut service2 = Config2::default();
        service2.trusted_devices = encrypted_listing(&[trusted_test_device(2, "b", now - 10)]);
        service2.trusted_floor = now - 5000;

        Config::hold_service_secrets_in_memory();
        assert!(Config::set_service_config(config, service2));

        // The person keeps A, never takes B, and the floor is the later one
        // (F1): an entry below F1 still does not count.
        assert!(
            Config::trusted_device_key_match("a", &[1u8; 32]).is_some(),
            "keeps its own list at start"
        );
        assert!(
            Config::trusted_device_key_match("b", &[2u8; 32]).is_none(),
            "never takes the service's list"
        );
        // Prove the floor is the later one (F1), not the service's older F2:
        // an entry between F2 and F1, read back through the floor, is dropped.
        let mut probe = Config2::get();
        probe.trusted_devices = encrypted_listing(&[
            trusted_test_device(1, "a", now - 10),
            trusted_test_device(3, "c", now - 3000),
        ]);
        Config2::set(probe);
        *TRUSTED_DEVICES.write().unwrap() = Default::default();
        assert!(Config::trusted_device_key_match("a", &[1u8; 32]).is_some());
        assert!(
            Config::trusted_device_key_match("c", &[3u8; 32]).is_none(),
            "the later floor still blocks an entry below it"
        );
    }

    fn trusted_test_device(k: u8, id: &str, time: i64) -> TrustedDevice {
        TrustedDevice {
            key: Bytes::from(vec![k; 32]),
            time,
            id: id.into(),
            name: "x".into(),
            platform: "linux".into(),
        }
    }

    // A permanent password really changed on the service ends the person's
    // trusts, and the raised floor keeps them out even when the service's
    // older config mirrors the trust back. #1298.
    #[test]
    fn a_changed_permanent_password_from_the_service_ends_the_trusts() {
        let _lock = config_state_test_lock();
        let _file_guard = ConfigFileRestoreGuard::new(Config::file());
        let _file2_guard = ConfigFileRestoreGuard::new(Config2::file());
        let _key_guard = KeyPairCacheGuard::new();
        let _state_guard = ConfigStateTestGuard::new(Config::default(), HashMap::new());
        let _state2_guard = Config2StateGuard::new(Config2::default());

        let old = test_permanent_password("old-password");
        let new = test_permanent_password("new-password");

        // The person holds a trust given under the old password.
        Config::set_permanent_password_storage_for_sync(&old.0, &old.1).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(5));
        let t_trust = crate::get_time();
        Config::add_trusted_device(trusted_test_device(1, "a", t_trust));
        assert!(Config::trusted_device_key_match("a", &[1u8; 32]).is_some());

        // A different permanent password arrives from the service.
        std::thread::sleep(std::time::Duration::from_millis(5));
        assert!(
            Config::set_permanent_password_storage_for_sync(&new.0, &new.1).unwrap(),
            "a different password is a real change"
        );
        assert!(
            Config::get_trusted_devices().is_empty(),
            "the new password ended the trust"
        );

        // The service's older config still carries the trust; the floor keeps
        // it out when it comes back.
        let mut stale = Config2::get();
        stale.trusted_devices = encrypted_listing(&[trusted_test_device(1, "a", t_trust)]);
        Config2::set_from_user_server(stale);
        assert!(
            Config::get_trusted_devices().is_empty(),
            "a trust from before the change is not revived"
        );
    }

    // A sync that carries no real password change leaves the trusts alone:
    // the same stored password and salt again, or nothing where there was
    // nothing. #1298.
    #[test]
    fn a_sync_without_a_real_password_change_keeps_the_trusts() {
        let _lock = config_state_test_lock();
        let _file_guard = ConfigFileRestoreGuard::new(Config::file());
        let _file2_guard = ConfigFileRestoreGuard::new(Config2::file());
        let _key_guard = KeyPairCacheGuard::new();
        let _state_guard = ConfigStateTestGuard::new(Config::default(), HashMap::new());
        let _state2_guard = Config2StateGuard::new(Config2::default());

        let pw = test_permanent_password("the-password");
        Config::set_permanent_password_storage_for_sync(&pw.0, &pw.1).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(5));
        Config::add_trusted_device(trusted_test_device(1, "a", crate::get_time()));
        assert!(Config::trusted_device_key_match("a", &[1u8; 32]).is_some());

        // The same stored password and salt again is not a change.
        assert!(
            !Config::set_permanent_password_storage_for_sync(&pw.0, &pw.1).unwrap(),
            "the same password is not a change"
        );
        assert!(
            Config::trusted_device_key_match("a", &[1u8; 32]).is_some(),
            "the trust survives an unchanged sync"
        );

        // Nothing sent where there is no password is not a change either.
        // The first empty sync clears the local password; after it, an empty
        // sync carries no change.
        Config::set_permanent_password_storage_for_sync("", "").unwrap();
        std::thread::sleep(std::time::Duration::from_millis(5));
        Config::add_trusted_device(trusted_test_device(2, "b", crate::get_time()));
        assert!(
            !Config::set_permanent_password_storage_for_sync("", "").unwrap(),
            "an empty sync where there is no password is not a change"
        );
        assert!(
            Config::trusted_device_key_match("b", &[2u8; 32]).is_some(),
            "the trust survives an empty sync"
        );
    }

    // The person's own password change does not boomerang: after the change
    // the person trusts a device again, and when the service echoes the same
    // password back that later trust stays. #1298.
    #[test]
    fn a_persons_own_password_change_does_not_wipe_a_later_trust() {
        let _lock = config_state_test_lock();
        let _file_guard = ConfigFileRestoreGuard::new(Config::file());
        let _file2_guard = ConfigFileRestoreGuard::new(Config2::file());
        let _key_guard = KeyPairCacheGuard::new();
        let _state_guard = ConfigStateTestGuard::new(Config::default(), HashMap::new());
        let _state2_guard = Config2StateGuard::new(Config2::default());

        // The person changes the permanent password: any earlier trust ends.
        assert!(Config::set_permanent_password("the-persons-password"));
        std::thread::sleep(std::time::Duration::from_millis(5));
        // Then trusts a device under the new password.
        Config::add_trusted_device(trusted_test_device(1, "a", crate::get_time()));
        assert!(Config::trusted_device_key_match("a", &[1u8; 32]).is_some());

        // The service echoes the person's own password back: no change, and
        // the trust given after it stays.
        let (storage, salt) = Config::get_local_permanent_password_storage_and_salt();
        assert!(
            !Config::set_permanent_password_storage_for_sync(&storage, &salt).unwrap(),
            "the person's own password comes back as no change"
        );
        assert!(
            Config::trusted_device_key_match("a", &[1u8; 32]).is_some(),
            "a trust given after the change is not wiped"
        );

        // The service's config comes back too, with its older floor; the
        // person keeps the later trust.
        let mut from_service = Config2::get();
        from_service.trusted_devices =
            encrypted_listing(&[trusted_test_device(2, "other", crate::get_time())]);
        Config2::set_from_user_server(from_service);
        assert!(
            Config::trusted_device_key_match("a", &[1u8; 32]).is_some(),
            "the later trust survives the service config"
        );
    }

    // A floor in the future (a clock that was ahead, on either side) does not
    // block new trusts across syncs: it drops out of the merge, so a trust
    // given now keeps counting through a sync in each direction. #1298.
    #[test]
    fn a_future_floor_does_not_block_new_trusts_across_syncs() {
        let _lock = config_state_test_lock();
        let _file_guard = ConfigFileRestoreGuard::new(Config::file());
        let _file2_guard = ConfigFileRestoreGuard::new(Config2::file());
        let _key_guard = KeyPairCacheGuard::new();
        let _state_guard = ConfigStateTestGuard::new(Config::default(), HashMap::new());
        let _state2_guard = Config2StateGuard::new(Config2::default());

        let future = crate::get_time() + 60 * 60 * 1000;
        let set_own_floor = |at: i64| {
            let mut c = CONFIG2.write().unwrap();
            c.trusted_floor = at;
            c.store();
            TRUSTED_DEVICES.write().unwrap().1 = false;
        };

        // Both sides hold a future floor; a sync brings this side to a sane
        // value (now - 1), not the future one.
        set_own_floor(future);
        let mut both_future = Config2::get();
        both_future.trusted_floor = future;
        Config2::set_from_user_server(both_future);

        // A new trust given now counts.
        Config::add_trusted_device(trusted_test_device(1, "a", crate::get_time()));
        assert!(
            Config::trusted_device_key_match("a", &[1u8; 32]).is_some(),
            "the new trust counts"
        );

        // The other side still holds the future floor; a sync in each
        // direction leaves the trust in place.
        let mut from_service = Config2::get();
        from_service.trusted_floor = future;
        Config2::set_from_user_server(from_service);
        assert!(
            Config::trusted_device_key_match("a", &[1u8; 32]).is_some(),
            "the trust survives a sync from the service"
        );

        let mut to_service = Config2::get();
        to_service.trusted_floor = future;
        Config2::set_from_other_process(to_service);
        assert!(
            Config::trusted_device_key_match("a", &[1u8; 32]).is_some(),
            "the trust survives the other direction"
        );
    }

    // The service raises the floor itself only for an older app's password
    // change (one that brings no later floor). A newer app brings its own later
    // floor, so a trust given after the change survives. #1298.
    #[test]
    fn the_service_raises_the_floor_only_for_an_older_apps_password_change() {
        let _lock = config_state_test_lock();
        let _file = ConfigFileRestoreGuard::new(Config::file());
        let _file2 = ConfigFileRestoreGuard::new(Config2::file());
        let _key = KeyPairCacheGuard::new();
        let _state = ConfigStateTestGuard::new(Config::default(), HashMap::new());
        let _state2 = Config2StateGuard::new(Config2::default());
        *TRUSTED_DEVICES.write().unwrap() = Default::default();
        let now = crate::get_time();
        let set_root_password = |p: &str| CONFIG.write().unwrap().password = p.to_owned();

        // Newer app: its config brings a later floor with the changed password,
        // so the floor is not raised to now and a trust given after the change
        // (A, dated after that floor) survives.
        set_root_password("service-password-0");
        Config::set_trusted_devices(vec![trusted_test_device(1, "a", now - 100)]);
        assert!(Config::trusted_device_key_match("a", &[1u8; 32]).is_some());
        let mut newer = Config2::get();
        newer.trusted_floor = now - 200;
        let mut newer_config = Config::get();
        newer_config.password = "service-password-1".to_owned();
        Config::set_from_user_server_at_service(newer_config, newer);
        assert!(
            Config::trusted_device_key_match("a", &[1u8; 32]).is_some(),
            "a trust given after a newer app's password change survives"
        );

        // Older app: no floor comes with the changed password, so the service
        // raises the floor itself and the older trust ends.
        *TRUSTED_DEVICES.write().unwrap() = Default::default();
        set_root_password("service-password-2");
        Config::set_trusted_devices(vec![trusted_test_device(2, "b", now - 100)]);
        assert!(Config::trusted_device_key_match("b", &[2u8; 32]).is_some());
        let mut older = Config2::get();
        older.trusted_floor = 0;
        let mut older_config = Config::get();
        older_config.password = "service-password-3".to_owned();
        Config::set_from_user_server_at_service(older_config, older);
        assert!(
            Config::trusted_device_key_match("b", &[2u8; 32]).is_none(),
            "an older app's password change raises the floor and ends the older trust"
        );

        // A floor from a clock that is ahead doesn't count, so it ends the
        // older trust too.
        Config::set_trusted_devices(vec![trusted_test_device(3, "c", crate::get_time())]);
        *TRUSTED_DEVICES.write().unwrap() = Default::default();
        CONFIG2.write().unwrap().trusted_floor = now - 1000;
        assert!(Config::trusted_device_key_match("c", &[3u8; 32]).is_some());
        let mut ahead = Config2::get();
        ahead.trusted_floor = now + 3_600_000;
        let mut ahead_config = Config::get();
        ahead_config.password = "service-password-4".to_owned();
        Config::set_from_user_server_at_service(ahead_config, ahead);
        assert!(Config::trusted_device_key_match("c", &[3u8; 32]).is_none());
    }

    // The person's window and their session host share one settings file. A
    // window that holds no secrets keeps the file's trusted list when it stores
    // a setting, so it can't drop a trust the session host added or bring a
    // removed one back. #1298.
    #[test]
    fn an_older_window_copy_keeps_the_files_trusted_list() {
        let _lock = config_state_test_lock();
        let _file = ConfigFileRestoreGuard::new(Config::file());
        let _file2 = ConfigFileRestoreGuard::new(Config2::file());
        let _key = KeyPairCacheGuard::new();
        let _state = ConfigStateTestGuard::new(Config::default(), HashMap::new());
        let _state2 = Config2StateGuard::new(Config2::default());
        let _holder = SecretsHolderGuard;
        let now = crate::get_time();

        // Read the list back from the file, as a restart or the session host
        // would.
        let file_has = |k: u8, id: &str| {
            Config2::set(Config2::load());
            *TRUSTED_DEVICES.write().unwrap() = Default::default();
            Config::trusted_device_key_match(id, &[k; 32]).is_some()
        };
        // A window holds no secrets and stores a setting with its own list.
        let window_stores_a_setting = |own: Config2| {
            Config::set_holds_secrets(false);
            Config2::set(own);
            *TRUSTED_DEVICES.write().unwrap() = Default::default();
            Config::set_option("nd-trusted-window-test".to_owned(), crate::get_time().to_string());
            Config::set_holds_secrets(true);
        };

        // A new trust is not lost: the window loaded an empty list, the session
        // host then wrote A, and the window stores a setting.
        Config::set_holds_secrets(true);
        *TRUSTED_DEVICES.write().unwrap() = Default::default();
        let stale_empty = Config2::get();
        Config::add_trusted_device(trusted_test_device(1, "a", now));
        window_stores_a_setting(stale_empty);
        assert!(file_has(1, "a"), "a new trust survives a window storing a setting");

        // A removed trust does not come back: the window still holds A, the
        // session host removed it, and the window stores a setting.
        Config::set_holds_secrets(true);
        *TRUSTED_DEVICES.write().unwrap() = Default::default();
        let stale_with_a = Config2::get();
        Config::remove_trusted_devices(&vec![Bytes::from(vec![1u8; 32])]);
        assert!(!file_has(1, "a"));
        window_stores_a_setting(stale_with_a);
        assert!(
            !file_has(1, "a"),
            "a removed trust is not brought back by a window storing a setting"
        );
    }

    // A future-dated entry (a clock behind) does not count, but stays in the
    // file, so correcting the clock does not lose it. #1298.
    #[test]
    fn a_future_dated_trust_stays_in_the_file_but_does_not_count() {
        let _lock = config_state_test_lock();
        let _state2 = Config2StateGuard::new(Config2::default());
        *TRUSTED_DEVICES.write().unwrap() = Default::default();
        let now = crate::get_time();
        Config::set_trusted_devices(vec![trusted_test_device(1, "a", now + 3_600_000)]);
        assert!(
            Config::trusted_device_key_match("a", &[1u8; 32]).is_none(),
            "a future-dated entry does not count"
        );
        // A read does not rewrite it away.
        *TRUSTED_DEVICES.write().unwrap() = Default::default();
        let _ = Config::get_trusted_devices();
        let (json, _, _) =
            decrypt_str_or_original(&Config2::get().trusted_devices, PASSWORD_ENC_VERSION);
        let stored: Vec<TrustedDevice> = serde_json::from_str(&json).unwrap_or_default();
        assert_eq!(stored.len(), 1, "the future-dated entry stays in the file");
    }

    #[test]
    fn trusting_or_removing_another_computer_keeps_a_future_dated_trust() {
        let _lock = config_state_test_lock();
        let _state2 = Config2StateGuard::new(Config2::default());
        *TRUSTED_DEVICES.write().unwrap() = Default::default();
        let now = crate::get_time();
        let ids = || {
            let mut ids: Vec<_> = Config::stored_trusted_devices().into_iter().map(|d| d.id).collect();
            ids.sort();
            ids
        };
        Config::set_trusted_devices(vec![trusted_test_device(1, "a", now + 3_600_000)]);
        Config::add_trusted_device(trusted_test_device(2, "b", now));
        assert_eq!(ids(), ["a", "b"]);
        Config::remove_trusted_devices(&vec![Bytes::from(vec![2u8; 32])]);
        assert_eq!(ids(), ["a"]);

        // One the floor ended doesn't come back when a new trust brings a
        // floor in the future down.
        CONFIG2.write().unwrap().trusted_floor = now + 7_200_000;
        Config::add_trusted_device(trusted_test_device(2, "b", now + 60_000));
        assert_eq!(ids(), ["b"]);
    }
    use super::{permanent_password::PERMANENT_PASSWORD_ENC_VERSION, *};
    use crate::audit::file::tests_dir;

    /// Held by every test that changes the process-wide config, also in
    /// other modules (websocket.rs): tests run in parallel.
    /// Also by the ones that decrypt: what doesn't open with the machine's ID
    /// is tried with the device's key, which caches the key pair in the
    /// config file of that moment (get_existing_key_pair).
    pub(crate) static CONFIG_STATE_TEST_LOCK: Mutex<()> = Mutex::new(());

    /// Takes [`CONFIG_STATE_TEST_LOCK`], also after a test failed while
    /// holding it, so one failure doesn't fail the other config tests.
    pub(crate) fn config_state_test_lock() -> std::sync::MutexGuard<'static, ()> {
        CONFIG_STATE_TEST_LOCK
            .lock()
            .unwrap_or_else(|err| err.into_inner())
    }

    pub(crate) struct ConfigStateTestGuard {
        original_config: Config,
        original_hard_settings: HashMap<String, String>,
    }

    pub(crate) struct ConfigFileRestoreGuard {
        path: PathBuf,
        original_content: Option<Vec<u8>>,
    }

    impl ConfigStateTestGuard {
        pub(crate) fn new(config: Config, hard_settings: HashMap<String, String>) -> Self {
            let original_config = Config::get();
            let original_hard_settings = HARD_SETTINGS.read().unwrap().clone();
            *CONFIG.write().unwrap() = config;
            *HARD_SETTINGS.write().unwrap() = hard_settings;
            Self {
                original_config,
                original_hard_settings,
            }
        }
    }

    impl Drop for ConfigStateTestGuard {
        fn drop(&mut self) {
            *CONFIG.write().unwrap() = self.original_config.clone();
            *HARD_SETTINGS.write().unwrap() = self.original_hard_settings.clone();
        }
    }

    impl ConfigFileRestoreGuard {
        pub(crate) fn new(path: PathBuf) -> Self {
            let original_content = fs::read(&path).ok();
            Self {
                path,
                original_content,
            }
        }
    }

    impl Drop for ConfigFileRestoreGuard {
        fn drop(&mut self) {
            if let Some(content) = &self.original_content {
                if let Some(parent) = self.path.parent() {
                    fs::create_dir_all(parent).ok();
                }
                fs::write(&self.path, content).ok();
            } else {
                fs::remove_file(&self.path).ok();
            }
        }
    }

    fn with_config_and_hard_settings<R>(
        config: Config,
        hard_settings: HashMap<String, String>,
        test: impl FnOnce() -> R,
    ) -> R {
        let _guard = config_state_test_lock();
        let _state_guard = ConfigStateTestGuard::new(config, hard_settings);
        test()
    }

    #[test]
    fn new_peer_keyboard_mode_uses_the_desktop_default() {
        let _guard = config_state_test_lock();
        let key = keys::OPTION_KEYBOARD_MODE;
        let previous = OVERWRITE_DISPLAY_SETTINGS
            .write()
            .unwrap()
            .insert(key.into(), "translate".into());
        let new_peer = PeerConfig::default().keyboard_mode;
        let unset = toml::from_str::<PeerConfig>("").unwrap()
            .keyboard_mode;
        let empty = toml::from_str::<PeerConfig>(r#"keyboard_mode = """#)
            .unwrap()
            .keyboard_mode;
        let saved = toml::from_str::<PeerConfig>(r#"keyboard_mode = "legacy""#)
            .unwrap()
            .keyboard_mode;
        let mut settings = OVERWRITE_DISPLAY_SETTINGS.write().unwrap();
        if let Some(value) = previous {
            settings.insert(key.into(), value);
        } else {
            settings.remove(key);
        }
        drop(settings);

        let expected = if cfg!(any(target_os = "android", target_os = "ios")) {
            ""
        } else {
            "translate"
        };
        assert_eq!(new_peer, expected);
        assert_eq!(unset, expected);
        assert_eq!(empty, expected);
        assert_eq!(saved, "legacy");
    }

    #[test]
    fn unset_or_invalid_keyboard_display_default_uses_map() {
        let _guard = config_state_test_lock();
        let key = keys::OPTION_KEYBOARD_MODE;
        let mut defaults = UserDefaultConfig::default();
        assert_eq!(defaults.get(key), "map");
        defaults.options.insert(key.into(), "invalid".into());
        assert_eq!(defaults.get(key), "map");
    }

    #[test]
    fn a_connection_mode_counts_only_for_the_server_that_set_it() {
        let mut config = LocalConfig::default();
        assert!(config.put_connection_mode("A", "incoming-only", 7, "a-7", "applied", ""));
        assert!(config.connection_mode_counts("A"));
        // Another server, or none: no mode and no revision
        assert!(!config.connection_mode_counts("B"));
        assert!(!config.connection_mode_counts(""));
        // A change of B the device refused leaves A's mode for a way back
        assert!(!config.put_connection_mode("B", "", 0, "", "rejected", "command_expired"));
        assert!(config.connection_mode_counts("A"));
        assert_eq!(config.neodesk_connection_mode, "incoming-only");
        // B's first change is B's
        assert!(config.put_connection_mode("B", "normal", 1, "b-1", "applied", ""));
        assert!(config.connection_mode_counts("B"));
        assert!(!config.connection_mode_counts("A"));

        // A mode no server set stays with every server
        let mut config = LocalConfig::default();
        config.neodesk_connection_mode = "incoming-only".to_owned();
        assert!(!config.connection_mode_unmarked("A"));
        assert!(config.put_connection_mode("A", "incoming-only", 0, "", "rejected", "command_expired"));
        assert!(config.connection_mode_counts("B"));

        // One a server set before its key was kept counts, and gets its key
        config.neodesk_connection_mode_revision = 7;
        assert!(config.connection_mode_counts("B"));
        assert!(config.connection_mode_unmarked("A"));
    }

    #[test]
    fn remote_connection_mode_requires_explicit_capability() {
        with_config_and_hard_settings(Config::default(), HashMap::new(), || {
            assert!(!is_remote_connection_mode_controlled());
            assert!(!is_incoming_only());
        });

        let mut hard_settings =
            HashMap::from([("remote-connection-mode".to_owned(), "Y".to_owned())]);
        with_config_and_hard_settings(Config::default(), hard_settings.clone(), || {
            assert!(is_remote_connection_mode_controlled());
            assert!(!is_incoming_only());
        });

        hard_settings.insert("conn-type".to_owned(), "incoming".to_owned());
        with_config_and_hard_settings(Config::default(), hard_settings, || {
            assert!(!is_remote_connection_mode_controlled());
            assert!(is_permanent_incoming_only());
            assert!(is_incoming_only());
        });
    }

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    #[test]
    fn test_id_differs_from_stock_rustdesk_on_one_computer() {
        let macs: [[u8; 6]; 5] = [
            [0x52, 0x54, 0x00, 0x12, 0x34, 0x56],
            [0xbc, 0x24, 0x11, 0x41, 0x4a, 0x8e],
            [0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
            [0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
            [0x02, 0x42, 0xac, 0x11, 0x00, 0x02],
        ];
        for mac in &macs {
            let stock = stock_id_from_mac(mac);
            let ours = neodesk_id_from_mac(mac);
            assert_ne!(ours, stock, "{mac:02x?}");
            assert!(ours <= 0x1FFFFFFF);
            // An install that stored stock RustDesk's ID moves to its own;
            // any other ID stays.
            assert_eq!(
                moved_stock_id_for_mac(&stock.to_string(), mac),
                Some(ours.to_string())
            );
            assert_eq!(moved_stock_id_for_mac(&ours.to_string(), mac), None);
            assert_eq!(moved_stock_id_for_mac("123456789x", mac), None);
        }
        // Stock RustDesk's own derivation stays as it is.
        assert_eq!(stock_id_from_mac(&macs[0]), 0x0012_3456);
        assert_eq!(stock_id_from_mac(&macs[3]), 0x1FFF_FFFF);
    }

    #[test]
    fn test_app_identity_is_neodesk() {
        assert_eq!(APP_NAME.read().unwrap().as_str(), "NeoDesk Desktop");
        #[cfg(target_os = "macos")]
        assert_eq!(ORG.read().unwrap().as_str(), "sk.neode");
        assert_eq!(EXE_NAME, "neodesk");
        assert_eq!(URI_SCHEME, "neodesk");
        assert_eq!(NEODESK_CLIENT_PRODUCT, "neodesk-desktop");
        assert_eq!(crate::VER_TYPE_RUSTDESK_CLIENT, "neodesk-client");
        // The config directory is named after the app.
        let path = Config::path("").to_string_lossy().to_lowercase();
        assert!(path.contains("neodesk"), "{path}");
    }

    #[test]
    fn test_serialize() {
        let cfg: Config = Default::default();
        let res = toml::to_string_pretty(&cfg);
        assert!(res.is_ok());
        let cfg: PeerConfig = Default::default();
        let res = toml::to_string_pretty(&cfg);
        assert!(res.is_ok());
    }

    /// Issue #497: a populated `LocalConfig` must survive the real save path.
    ///
    /// The client persists `_local` through `confy`, which uses `toml` 0.5. That
    /// writer emits `HashMap` fields as tables and rejects a primitive value that
    /// follows one, so `Config::store_` logged
    /// "Failed to serialize configuration data into TOML" on every save and the
    /// config silently stopped persisting.
    ///
    /// `toml::to_string_pretty` cannot catch this: the crate's direct `toml`
    /// dependency is 0.7, which reorders fields. The test therefore goes through
    /// `confy` exactly like production does.
    #[test]
    fn test_local_config_persists_through_confy() {
        let dir = tests_dir("localconfig");
        let path = dir.join("_local.toml");

        let mut cfg = LocalConfig::default();
        cfg.remote_id = "123456789".to_owned();
        cfg.kb_layout_type = "map".to_owned();
        cfg.size = (100, 200, 800, 600);
        cfg.fav = vec!["111222333".to_owned(), "444555666".to_owned()];
        cfg.neodesk_connection_mode = "incoming-only".to_owned();
        cfg.neodesk_connection_mode_revision = 7;
        cfg.neodesk_connection_mode_command_id = "cmd-42".to_owned();
        cfg.neodesk_connection_mode_status = "applied".to_owned();
        cfg.neodesk_connection_mode_error = String::new();
        cfg.neodesk_connection_mode_server = "server-key".to_owned();
        cfg.options.insert("enable-audio".to_owned(), "Y".to_owned());
        cfg.options
            .insert("custom-rendezvous-server".to_owned(), "panel.example".to_owned());
        cfg.ui_flutter
            .insert("theme".to_owned(), "dark".to_owned());

        // This is the call `Config::store_::<LocalConfig>` makes.
        confy::store_path(&path, cfg.clone())
            .expect("storing a populated LocalConfig must not fail (issue #497)");

        let text = std::fs::read_to_string(&path).expect("config file must exist");
        let first_table = text.find("\n[").unwrap_or(text.len());
        let mode_pos = text
            .find("neodesk_connection_mode")
            .expect("connection mode must be written");
        assert!(
            mode_pos < first_table,
            "scalar fields must precede map tables:\n{}",
            text
        );

        let parsed: LocalConfig = confy::load_path(&path).expect("stored config must load");
        assert_eq!(parsed.remote_id, cfg.remote_id);
        assert_eq!(parsed.fav, cfg.fav);
        assert_eq!(parsed.size, cfg.size);
        assert_eq!(
            parsed.neodesk_connection_mode,
            cfg.neodesk_connection_mode
        );
        assert_eq!(
            parsed.neodesk_connection_mode_revision,
            cfg.neodesk_connection_mode_revision
        );
        assert_eq!(
            parsed.neodesk_connection_mode_command_id,
            cfg.neodesk_connection_mode_command_id
        );
        assert_eq!(
            parsed.neodesk_connection_mode_status,
            cfg.neodesk_connection_mode_status
        );
        assert_eq!(
            parsed.neodesk_connection_mode_server,
            cfg.neodesk_connection_mode_server
        );
        assert_eq!(parsed.options, cfg.options);
        assert_eq!(parsed.ui_flutter, cfg.ui_flutter);

        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_dir(&dir);
    }

    fn local_config_test_file(name: &str) -> PathBuf {
        tests_dir(name).join("_local.toml")
    }

    fn local_option(config: &LocalConfig, key: &str) -> Option<String> {
        config.options.get(key).cloned()
    }

    /// The window and the person's server process keep the same `_local`
    /// file on Linux and macOS. The server process stored its telemetry
    /// sequence from the copy it loaded at its start and took out the
    /// language and theme the window had saved since; they were gone at the
    /// next start of the window.
    #[test]
    fn test_local_config_change_keeps_what_another_process_stored() {
        let path = local_config_test_file("two-processes");
        let mut start = LocalConfig::default();
        start
            .options
            .insert("neodesk-telemetry-sequence".to_owned(), "10".to_owned());
        store_path(path.clone(), &start).unwrap();
        let window: LocalConfig = confy::load_path(&path).unwrap();
        let server: LocalConfig = confy::load_path(&path).unwrap();

        let window = change_local_config_file(&path, &window, |c| {
            c.options.insert("lang".to_owned(), "de".to_owned());
            c.options.insert("theme".to_owned(), "dark".to_owned());
            true
        });
        let server = change_local_config_file(&path, &server, |c| {
            c.options
                .insert("neodesk-telemetry-sequence".to_owned(), "11".to_owned());
            true
        });

        let stored: LocalConfig = confy::load_path(&path).unwrap();
        assert_eq!(local_option(&stored, "lang").as_deref(), Some("de"));
        assert_eq!(local_option(&stored, "theme").as_deref(), Some("dark"));
        assert_eq!(
            local_option(&stored, "neodesk-telemetry-sequence").as_deref(),
            Some("11")
        );
        assert_eq!(local_option(&server, "lang").as_deref(), Some("de"));

        // The window's next setting keeps the server process's sequence.
        change_local_config_file(&path, &window, |c| {
            c.fav = vec!["123456789".to_owned()];
            true
        });
        let stored: LocalConfig = confy::load_path(&path).unwrap();
        assert_eq!(
            local_option(&stored, "neodesk-telemetry-sequence").as_deref(),
            Some("11")
        );
        assert_eq!(local_option(&stored, "theme").as_deref(), Some("dark"));
        assert_eq!(stored.fav, vec!["123456789".to_owned()]);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    /// Without a file to read, a change starts from the process's own copy.
    #[test]
    fn test_local_config_change_without_a_file_keeps_memory() {
        let path = local_config_test_file("no-file");
        let mut memory = LocalConfig::default();
        memory.options.insert("lang".to_owned(), "de".to_owned());
        let kept = change_local_config_file(&path, &memory, |c| {
            c.options.insert("theme".to_owned(), "dark".to_owned());
            true
        });
        assert_eq!(local_option(&kept, "lang").as_deref(), Some("de"));
        let stored: LocalConfig = confy::load_path(&path).unwrap();
        assert_eq!(local_option(&stored, "lang").as_deref(), Some("de"));
        assert_eq!(local_option(&stored, "theme").as_deref(), Some("dark"));

        // No change, nothing stored.
        let other = local_config_test_file("no-change");
        change_local_config_file(&other, &memory, |_| false);
        assert!(!other.exists());
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
        let _ = std::fs::remove_dir_all(other.parent().unwrap());
    }

    /// Even an empty `LocalConfig` must produce valid TOML — this is the state
    /// a fresh install saves on first launch.
    #[test]
    fn test_local_config_default_round_trip() {
        let cfg = LocalConfig::default();
        let text = toml::to_string_pretty(&cfg).expect("default LocalConfig must serialise");
        let parsed: LocalConfig = toml::from_str(&text).expect("default LocalConfig must parse");
        assert_eq!(parsed.remote_id, "");
        assert_eq!(parsed.neodesk_connection_mode, "");
        assert!(parsed.options.is_empty());
        assert!(parsed.ui_flutter.is_empty());
    }

    #[test]
    fn test_hbbs_00_hashed_preset_password_storage_matches_plain_with_salt() {
        let salt = "salt123";
        let h1 = compute_permanent_password_h1("p@ssw0rd", salt);
        let storage = "00".to_owned() + &base64::encode(h1, base64::Variant::Original);
        let hard_settings = HashMap::from([
            ("password".to_owned(), storage),
            ("salt".to_owned(), salt.to_owned()),
        ]);

        with_config_and_hard_settings(Config::default(), hard_settings, || {
            assert!(Config::has_permanent_password());
            assert!(Config::has_usable_preset_password());
            assert!(Config::is_using_preset_password());
            assert_eq!(Config::get_effective_permanent_password_salt(), salt);
        });
    }

    #[test]
    fn test_legacy_plain_preset_password_with_00_hash_shape_without_salt_keeps_old_behavior() {
        let h1 = compute_permanent_password_h1("p@ssw0rd", "salt123");
        let storage = "00".to_owned() + &base64::encode(h1, base64::Variant::Original);
        let hard_settings = HashMap::from([("password".to_owned(), storage.clone())]);

        let mut config = Config::default();
        config.salt = "local1".to_owned();

        with_config_and_hard_settings(config, hard_settings, || {
            assert!(Config::has_permanent_password());
            assert!(Config::has_usable_preset_password());
            assert!(Config::is_using_preset_password());
            assert_eq!(Config::get_effective_permanent_password_salt(), "local1");
        });
    }

    // The minimum length is the dialog's rule: a shorter password that a
    // deployment script set (`--password`) or an older version stored is
    // still stored and still lets the other side in.
    #[test]
    fn test_short_permanent_password_is_stored_and_verifies() {
        let _guard = config_state_test_lock();
        let _file_guard = ConfigFileRestoreGuard::new(Config::file());
        let _state_guard = ConfigStateTestGuard::new(Config::default(), HashMap::new());
        let short = "12345";
        assert!(!is_permanent_password_long_enough(short));

        assert!(Config::set_permanent_password(short));

        assert!(Config::has_local_permanent_password());
        let (storage, salt) = Config::get_local_permanent_password_storage_and_salt();
        let stored = decode_permanent_password_h1_from_storage(&storage).unwrap();
        assert_eq!(stored, compute_permanent_password_h1(short, &salt));
        assert_ne!(stored, compute_permanent_password_h1("12346", &salt));
        // Loading the stored config again keeps it as it is
        let loaded = Config::load_::<Config>("");
        assert_eq!(loaded.password, storage);
    }

    #[test]
    fn test_local_hashed_permanent_password_without_salt_is_not_reported_as_set() {
        let h1 = compute_permanent_password_h1("p@ssw0rd", "salt123");
        let mut config = Config::default();
        config.password = encode_permanent_password_encrypted_storage_from_h1(&h1).unwrap();

        with_config_and_hard_settings(config, HashMap::new(), || {
            assert!(!Config::has_permanent_password());
            assert!(!Config::has_local_permanent_password());
            assert!(!Config::is_using_preset_password());
        });
    }

    #[test]
    fn test_invalid_local_hashed_password_does_not_generate_effective_salt() {
        let h1 = compute_permanent_password_h1("p@ssw0rd", "salt123");
        let mut config = Config::default();
        config.password = encode_permanent_password_encrypted_storage_from_h1(&h1).unwrap();

        with_config_and_hard_settings(config, HashMap::new(), || {
            assert_eq!(Config::get_effective_permanent_password_salt(), "");
            assert_eq!(
                Config::get_local_permanent_password_storage_and_salt().1,
                ""
            );
        });
    }

    #[test]
    fn test_legacy_plain_preset_password_uses_local_salt_for_challenge() {
        let mut config = Config::default();
        config.salt = "local1".to_owned();
        let hard_settings = HashMap::from([("password".to_owned(), "legacy-password".to_owned())]);

        with_config_and_hard_settings(config, hard_settings, || {
            assert_eq!(Config::get_effective_permanent_password_salt(), "local1");
            assert!(Config::has_permanent_password());
            assert!(Config::is_using_preset_password());
        });
    }

    #[test]
    fn test_malformed_preset_password_with_salt_is_not_usable() {
        for storage in ["01secret", "00not-a-valid-hash"] {
            let hard_settings = HashMap::from([
                ("password".to_owned(), storage.to_owned()),
                ("salt".to_owned(), "preset-salt".to_owned()),
            ]);

            with_config_and_hard_settings(Config::default(), hard_settings, || {
                assert_eq!(Config::get_effective_permanent_password_salt(), "");
                assert_eq!(
                    Config::get_local_permanent_password_storage_and_salt().1,
                    ""
                );
                assert!(!Config::has_permanent_password());
                assert!(!Config::is_using_preset_password());
            });
        }
    }

    #[test]
    fn test_validate_or_decrypt_keeps_plaintext_permanent_password_unchanged() {
        let _guard = config_state_test_lock();
        let mut cfg = Config::default();
        cfg.password = "p@ssw0rd".to_owned();
        cfg.salt = "".to_owned();
        Config::validate_or_decrypt_permanent_password_storage(&mut cfg).unwrap();
        assert_eq!(cfg.password, "p@ssw0rd");
        assert!(cfg.salt.is_empty());
    }

    #[test]
    fn test_validate_or_decrypt_decrypts_00_permanent_password_without_forcing_store() {
        let _guard = config_state_test_lock();
        let mut cfg = Config::default();
        let legacy_storage =
            encrypt_str_or_original("legacy-secret", PASSWORD_ENC_VERSION, ENCRYPT_MAX_LEN);
        cfg.password = legacy_storage;
        cfg.salt = "".to_owned();
        Config::validate_or_decrypt_permanent_password_storage(&mut cfg).unwrap();
        assert_eq!(cfg.password, "legacy-secret");
        assert!(cfg.salt.is_empty());
    }

    #[test]
    fn test_validate_or_decrypt_rejects_corrupted_00_permanent_password_storage() {
        let _guard = config_state_test_lock();
        let legacy_storage =
            encrypt_str_or_original("legacy-secret", PASSWORD_ENC_VERSION, ENCRYPT_MAX_LEN);
        let mut invalid_payload = base64::decode(
            &legacy_storage.as_bytes()[PASSWORD_ENC_VERSION.len()..],
            base64::Variant::Original,
        )
        .unwrap();
        *invalid_payload.last_mut().unwrap() ^= 1;

        let mut cfg = Config::default();
        cfg.password = PASSWORD_ENC_VERSION.to_owned()
            + &base64::encode(invalid_payload, base64::Variant::Original);
        cfg.salt = "salt123".to_owned();

        assert!(Config::validate_or_decrypt_permanent_password_storage(&mut cfg).is_err());
    }

    #[test]
    fn test_validate_or_decrypt_rejects_encrypted_hashed_permanent_password_without_salt() {
        let _guard = config_state_test_lock();
        let mut cfg = Config::default();
        let h1 = compute_permanent_password_h1("p@ssw0rd", "salt123");
        cfg.password = encode_permanent_password_encrypted_storage_from_h1(&h1).unwrap();
        let original_password = cfg.password.clone();

        assert!(Config::validate_or_decrypt_permanent_password_storage(&mut cfg).is_err());
        assert_eq!(cfg.password, original_password);
        assert!(cfg.salt.is_empty());
    }

    #[test]
    fn test_set_does_not_validate_or_decrypt_permanent_password_storage_in_memory() {
        let mut cfg = Config::default();
        let invalid_payload =
            crate::password_security::symmetric_crypt(b"not-a-hash", true).unwrap();
        let invalid_storage = PERMANENT_PASSWORD_ENC_VERSION.to_owned()
            + &base64::encode(invalid_payload, base64::Variant::Original);
        cfg.password = invalid_storage.clone();
        cfg.id = "123456789".to_owned();

        with_config_and_hard_settings(Config::default(), HashMap::new(), || {
            assert!(Config::set(cfg));

            let updated = Config::get();
            assert_eq!(updated.password, invalid_storage);
            assert!(updated.salt.is_empty());
            assert_eq!(updated.id, "123456789");
        });
    }

    #[test]
    fn test_store_keeps_existing_enc_id_when_id_is_unchanged() {
        let mut cfg = Config::default();
        cfg.id = "123456789".to_owned();
        cfg.enc_id = encrypt_str_or_original(&cfg.id, PASSWORD_ENC_VERSION, ENCRYPT_MAX_LEN);
        let original_enc_id = cfg.enc_id.clone();

        with_config_and_hard_settings(Config::default(), HashMap::new(), || {
            assert!(Config::set(cfg));

            assert_eq!(Config::load().enc_id, original_enc_id);
            assert_eq!(Config::get().id, "123456789");
        });
    }

    #[test]
    fn test_store_rewrites_enc_id_when_id_changes() {
        let original_id = "123456789";
        let updated_id = "987654321";
        let mut cfg = Config::default();
        cfg.id = updated_id.to_owned();
        let original_enc_id =
            encrypt_str_or_original(original_id, PASSWORD_ENC_VERSION, ENCRYPT_MAX_LEN);
        cfg.enc_id = original_enc_id.clone();

        with_config_and_hard_settings(Config::default(), HashMap::new(), || {
            assert!(Config::set(cfg));

            let stored = Config::load().enc_id;
            let (stored_id, encrypted, _) = decrypt_str_or_original(&stored, PASSWORD_ENC_VERSION);
            assert_ne!(stored, original_enc_id);
            assert!(encrypted);
            assert_eq!(stored_id, updated_id);
            assert_eq!(Config::get().id, updated_id);
        });
    }

    #[test]
    fn test_config2_store_keeps_existing_unlock_pin_when_pin_is_unchanged() {
        let _guard = config_state_test_lock();
        let _file_guard = ConfigFileRestoreGuard::new(Config::file_("2"));
        let pin = "123456";
        let original_unlock_pin =
            encrypt_str_or_original(pin, PASSWORD_ENC_VERSION, ENCRYPT_MAX_LEN);
        let mut cfg = Config2 {
            unlock_pin: original_unlock_pin.clone(),
            ..Default::default()
        };
        Config::store_(&cfg, "2");
        let (unlock_pin, decrypted, _) =
            decrypt_str_or_original(&cfg.unlock_pin, PASSWORD_ENC_VERSION);
        assert!(decrypted);
        cfg.unlock_pin = unlock_pin;
        cfg.nat_type = 1;

        cfg.store();

        let stored = Config::load_::<Config2>("2");
        assert_eq!(stored.unlock_pin, original_unlock_pin);
    }

    /// Takes the cached key pair for a test and puts it back afterwards.
    /// Empties the cached key pair for a test and puts it back after.
    pub(crate) struct KeyPairCacheGuard(Option<KeyPair>);

    impl KeyPairCacheGuard {
        pub(crate) fn new() -> Self {
            Self(KEY_PAIR.lock().unwrap().take())
        }

        /// Caches `key_pair` for the test, so Config::get_key_pair neither
        /// makes a key nor stores one in the config file the other config
        /// tests use.
        pub(crate) fn holding(key_pair: KeyPair) -> Self {
            Self(KEY_PAIR.lock().unwrap().replace(key_pair))
        }
    }

    impl Drop for KeyPairCacheGuard {
        fn drop(&mut self) {
            *KEY_PAIR.lock().unwrap() = self.0.take();
        }
    }

    // A join run as `--join` writes the device's key pair from its own
    // process while the service's server process runs with a config it
    // loaded before. When the server process then confirms the key and
    // stores its config, the key pair must stay in the file (L438).
    #[test]
    fn test_store_keeps_a_key_pair_another_process_wrote() {
        let _guard = config_state_test_lock();
        let _file_guard = ConfigFileRestoreGuard::new(Config::file());
        let _state_guard = ConfigStateTestGuard::new(Config::default(), HashMap::new());
        let mut joined = Config::default();
        joined.key_pair = (vec![7u8; 64], vec![9u8; 32]);
        Config::store_(&joined, "");

        Config::set_key_confirmed(true);

        let stored = Config::load_::<Config>("");
        assert_eq!(stored.key_pair, joined.key_pair);
        assert!(stored.key_confirmed);
    }

    // Two processes of a client at the same time, such as the service of a
    // new computer that starts while a join makes its key: what one writes
    // must not fall between the other's reading and writing.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn a_process_waits_while_another_one_changes_the_settings() {
        let _guard = config_state_test_lock();
        let _file_guard = ConfigFileRestoreGuard::new(Config::file());
        let _key_guard = KeyPairCacheGuard::new();
        let _state_guard = ConfigStateTestGuard::new(Config::default(), HashMap::new());
        let while_another_makes_the_key = |this: fn() -> KeyPair| {
            Config::store_(&Config::default(), "");
            let turn = SettingsTurn::take(&Config::file());
            let this = std::thread::spawn(this);
            std::thread::sleep(Duration::from_millis(200));
            let mut joined = Config::default();
            joined.key_pair = test_key_pair();
            Config::store_(&joined, "");
            drop(turn);
            (this.join().unwrap(), joined.key_pair)
        };

        let (_, made) = while_another_makes_the_key(|| {
            Config::set_key_confirmed(true);
            Default::default()
        });
        let stored = Config::load_::<Config>("");
        assert!(stored.key_pair == made, "the other process's key is lost");
        assert!(stored.key_confirmed, "what this process stored is lost");

        let (taken, made) = while_another_makes_the_key(Config::get_key_pair);
        assert!(taken == made, "this process made a key of its own");
        assert!(stored_key_pair() == made);
    }

    // The same for the other file: a process without the secrets keeps the
    // ones that are in it.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn a_secret_another_process_stores_stays_in_the_second_file() {
        let _guard = config_state_test_lock();
        let _file_guard = ConfigFileRestoreGuard::new(Config2::file());
        let _key_guard = KeyPairCacheGuard::new();
        let _state_guard = ConfigStateTestGuard::new(Config::default(), HashMap::new());
        let _state2 = Config2StateGuard::new(Config2::default());
        let _holder = SecretsHolderGuard;
        Config::set_holds_secrets(false);
        Config::store_(&Config2::default(), "2");

        let turn = SettingsTurn::take(&Config2::file());
        let this =
            std::thread::spawn(|| Config::set_option("hide-tray".to_owned(), "Y".to_owned()));
        std::thread::sleep(Duration::from_millis(200));
        let mut of_holder = Config2::default();
        of_holder.unlock_pin = "the holder's".to_owned();
        Config::store_(&of_holder, "2");
        drop(turn);
        this.join().unwrap();

        let stored = Config::load_::<Config2>("2");
        assert_eq!(stored.unlock_pin, of_holder.unlock_pin);
        assert_eq!(stored.options.get("hide-tray").map(String::as_str), Some("Y"));
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn a_process_that_hangs_does_not_stop_the_others() {
        let _guard = config_state_test_lock();
        let _file_guard = ConfigFileRestoreGuard::new(Config::file());
        let _state_guard = ConfigStateTestGuard::new(Config::default(), HashMap::new());
        Config::store_(&Config::default(), "");
        let _turn = SettingsTurn::take(&Config::file());
        let begin = Instant::now();
        std::thread::spawn(|| Config::set_key_confirmed(true))
            .join()
            .unwrap();
        assert!(begin.elapsed() < Duration::from_secs(5));
        assert!(Config::load_::<Config>("").key_confirmed);
    }

    // A key pair made now is not the key any server confirmed, so the
    // client registers it instead of only sending heartbeats (L438).
    #[test]
    fn test_a_new_key_pair_is_stored_unconfirmed() {
        use std::time::{Duration, Instant};
        let _guard = config_state_test_lock();
        let _file_guard = ConfigFileRestoreGuard::new(Config::file());
        let _key_guard = KeyPairCacheGuard::new();
        let mut confirmed = Config::default();
        confirmed.key_confirmed = true;
        confirmed
            .keys_confirmed
            .insert("10.0.0.1:21116".to_owned(), true);
        Config::store_(&confirmed, "");
        let _state_guard = ConfigStateTestGuard::new(confirmed, HashMap::new());

        let (_, pk) = Config::get_key_pair();

        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let stored = Config::load_::<Config>("");
            if stored.key_pair.1 == pk {
                assert!(!stored.key_confirmed);
                assert!(stored.keys_confirmed.is_empty());
                break;
            }
            assert!(Instant::now() < deadline, "the new key pair was not stored");
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(!Config::get_key_confirmed());
    }

    /// Makes this test process the holder of the device's secrets again
    /// after a test (L442).
    struct SecretsHolderGuard;

    impl Drop for SecretsHolderGuard {
        fn drop(&mut self) {
            Config::set_holds_secrets(true);
        }
    }

    /// Ends the mode that holds the service's secrets in memory after a test.
    struct ClearMemoryMode;

    impl Drop for ClearMemoryMode {
        fn drop(&mut self) {
            MEMORY_SECRETS.store(false, std::sync::atomic::Ordering::SeqCst);
        }
    }

    /// Puts CONFIG2 back as it was after a test.
    pub(crate) struct Config2StateGuard(Config2);

    impl Config2StateGuard {
        pub(crate) fn new(config: Config2) -> Self {
            Self(std::mem::replace(&mut *CONFIG2.write().unwrap(), config))
        }
    }

    impl Drop for Config2StateGuard {
        fn drop(&mut self) {
            *CONFIG2.write().unwrap() = std::mem::take(&mut self.0);
        }
    }

    /// A key pair made for the test; nothing prints it.
    pub(crate) fn test_key_pair() -> KeyPair {
        let (pk, sk) = sign::gen_keypair();
        (sk.0.to_vec(), pk.0.to_vec())
    }

    fn stored_key_pair() -> KeyPair {
        Config::load_::<Config>("").key_pair
    }

    /// A stored permanent password and its salt as the holder makes them.
    fn test_permanent_password(password: &str) -> (String, String) {
        let previous = Config::get();
        assert!(Config::set_permanent_password(password));
        let storage_and_salt = Config::get_local_permanent_password_storage_and_salt();
        *CONFIG.write().unwrap() = previous;
        storage_and_salt
    }

    /// Files as an older version left them in the person's profile: the key
    /// pair, a stored permanent password and a 2FA secret, next to settings
    /// that are no secret.
    fn write_profile_with_secrets(
        key_pair: &KeyPair,
        (storage, salt): &(String, String),
        two_fa: &str,
    ) {
        let mut config = Config::default();
        config.key_pair = key_pair.clone();
        config.password = storage.clone();
        config.salt = salt.clone();
        config.id = "123456789".to_owned();
        Config::store_(&config, "");
        let mut config2 = Config2::default();
        config2
            .options
            .insert(keys::OPTION_2FA.to_owned(), two_fa.to_owned());
        config2
            .options
            .insert("custom-rendezvous-server".to_owned(), "example.org".to_owned());
        Config::store_(&config2, "2");
    }

    // A process of the person's (the window of an installed client) does
    // not hold the device's secrets: it never keeps, loads or makes a secret
    // key, a stored permanent password or a 2FA secret, and the copies an
    // older version left in its files stay there as they are until the
    // service holds the secrets (L442).
    #[test]
    fn test_a_process_that_does_not_hold_the_secrets_never_keeps_them() {
        let _guard = config_state_test_lock();
        let _file_guard = ConfigFileRestoreGuard::new(Config::file());
        let _file2_guard = ConfigFileRestoreGuard::new(Config2::file());
        let _key_guard = KeyPairCacheGuard::new();
        let _holder_guard = SecretsHolderGuard;
        let _state_guard = ConfigStateTestGuard::new(Config::default(), HashMap::new());
        let _state2_guard = Config2StateGuard::new(Config2::default());
        let legacy = test_key_pair();
        let password = test_permanent_password("legacy-password");
        write_profile_with_secrets(&legacy, &password, "legacy-2fa");
        *CONFIG.write().unwrap() = Config::load();
        *CONFIG2.write().unwrap() = Config2::load();
        let raw = Config::load_::<Config>("");
        let raw2 = Config::load_::<Config2>("2").options;

        Config::set_holds_secrets(false);

        assert!(
            Config::get().key_pair.0.is_empty(),
            "the secret key stayed in memory"
        );
        assert!(
            Config::get_key_pair().0.is_empty(),
            "get_key_pair gave a secret key"
        );
        assert!(Config::get_existing_key_pair().map_or(true, |k| k.0.is_empty()));
        assert!(
            Config::get_local_permanent_password_storage_and_salt().0.is_empty(),
            "the stored permanent password stayed in memory"
        );
        assert!(
            Config::get_option(keys::OPTION_2FA).is_empty(),
            "the 2FA secret stayed in memory"
        );
        assert_eq!(Config::get_option("custom-rendezvous-server"), "example.org");

        let mut synced = Config::get();
        synced.key_pair = test_key_pair();
        synced.password = password.0.clone();
        // A change that is no secret, so the config is stored
        synced.key_confirmed = !synced.key_confirmed;
        assert!(Config::set(synced));
        let mut synced2 = Config2::get();
        synced2
            .options
            .insert(keys::OPTION_2FA.to_owned(), "synced-2fa".to_owned());
        Config2::set(synced2);
        Config::set_option(keys::OPTION_2FA.to_owned(), "set-2fa".to_owned());
        let mut options = Config::get_options();
        options.insert(keys::OPTION_2FA.to_owned(), "options-2fa".to_owned());
        Config::set_options(options);
        assert!(!Config::set_permanent_password("new-password"));
        assert!(
            Config::get().key_pair.0.is_empty(),
            "a secret key from another process was kept"
        );
        assert!(Config::get_local_permanent_password_storage_and_salt()
            .0
            .is_empty());
        assert!(Config::get_option(keys::OPTION_2FA).is_empty());

        // A process started as one that does not hold them loads none either
        *CONFIG.write().unwrap() = Config::load();
        *CONFIG2.write().unwrap() = Config2::load();
        assert!(Config::get().key_pair.0.is_empty());
        assert!(
            Config::get_local_permanent_password_storage_and_salt()
                .0
                .is_empty(),
            "loading kept the stored permanent password"
        );
        assert!(
            Config::get_option(keys::OPTION_2FA).is_empty(),
            "loading kept the 2FA secret"
        );

        // Neither storing nor a key made in the background changed the files
        std::thread::sleep(Duration::from_millis(200));
        let after = Config::load_::<Config>("");
        assert!(after.key_pair == legacy, "the key pair in the file changed");
        assert!(after.password == raw.password, "the stored password in the file changed");
        assert_eq!(after.salt, raw.salt);
        assert_eq!(
            Config::load_::<Config2>("2").options.get(keys::OPTION_2FA),
            raw2.get(keys::OPTION_2FA),
            "the 2FA secret in the file changed"
        );
    }

    #[test]
    fn test_a_session_host_keeps_the_service_identity_in_memory_only() {
        let _guard = config_state_test_lock();
        let _file = ConfigFileRestoreGuard::new(Config::file());
        let _file2 = ConfigFileRestoreGuard::new(Config2::file());
        let _key = KeyPairCacheGuard::new();
        let _state = ConfigStateTestGuard::new(Config::default(), HashMap::new());
        let _state2 = Config2StateGuard::new(Config2::default());
        let _mode = ClearMemoryMode;
        let key = test_key_pair();
        let password = test_permanent_password("legacy-password");
        write_profile_with_secrets(&key, &password, "legacy-2fa");
        let (config, config2) = (Config::load(), Config2::load());

        Config::hold_service_secrets_in_memory();
        assert_eq!(Config::get_key_pair(), KeyPair::default());
        assert!(Config::get_existing_key_pair().is_none());
        assert!(Config::secrets_in_files().is_some());
        assert!(!Config::set_service_config(
            Config::default(),
            Config2::default()
        ));

        assert!(Config::set_service_config(config, config2));
        assert!(Config::remove_secrets_from_files());
        assert_eq!(Config::get_key_pair(), key);
        assert!(Config::has_permanent_password());
        assert_eq!(Config::get_option(keys::OPTION_2FA), "legacy-2fa");
        Config::set_key_confirmed(true);
        assert!(Config::set_permanent_password("updated-password"));
        Config::set_option(keys::OPTION_2FA.to_owned(), "updated-2fa".to_owned());
        assert!(Config::secrets_in_files().is_none());

        // Losing root before another startup cannot cause fresh identity
        // generation or bring back the old key from the user profile.
        Config::hold_service_secrets_in_memory();
        assert_eq!(Config::get_key_pair(), KeyPair::default());
        assert!(Config::get_existing_key_pair().is_none());
        assert!(Config::secrets_in_files().is_none());
    }

    #[test]
    fn test_scrubbing_a_renamed_profile_keeps_its_settings_and_order() {
        let _guard = config_state_test_lock();
        let config_path = Config::file().with_file_name("previous-test-profile.toml");
        let settings_path = Config::file().with_file_name("previous-test-profile2.toml");
        let _file = ConfigFileRestoreGuard::new(config_path.clone());
        let _file2 = ConfigFileRestoreGuard::new(settings_path.clone());
        let config = Config {
            id: "123456789".to_owned(),
            password: "old password".to_owned(),
            key_pair: test_key_pair(),
            ..Default::default()
        };
        let mut settings = Config2::default();
        settings.options.insert(keys::OPTION_2FA.to_owned(), "old secret".to_owned());
        settings.options.insert("custom-rendezvous-server".to_owned(), "example.org".to_owned());
        store_path(config_path.clone(), config).unwrap();
        store_path(settings_path.clone(), settings).unwrap();
        let timestamp = filetime::FileTime::from_unix_time(1_600_000_000, 0);
        filetime::set_file_mtime(&config_path, timestamp).unwrap();

        assert!(Config::strip_profile_secrets(config_path.clone(), settings_path.clone()));
        let config = load_path::<Config>(config_path.clone());
        let settings = load_path::<Config2>(settings_path);
        assert!(config.key_pair.0.is_empty() && config.password.is_empty());
        assert_eq!(config.id, "123456789");
        assert!(!settings.options.contains_key(keys::OPTION_2FA));
        assert_eq!(settings.options["custom-rendezvous-server"], "example.org");
        assert_eq!(filetime::FileTime::from_last_modification_time(&fs::metadata(config_path).unwrap()), timestamp);
    }

    #[test]
    fn test_the_secrets_leave_the_files_of_a_process_that_does_not_hold_them() {
        let _guard = config_state_test_lock();
        let _file_guard = ConfigFileRestoreGuard::new(Config::file());
        let _file2_guard = ConfigFileRestoreGuard::new(Config2::file());
        let _key_guard = KeyPairCacheGuard::new();
        let _holder_guard = SecretsHolderGuard;
        let _state_guard = ConfigStateTestGuard::new(Config::default(), HashMap::new());
        let _state2_guard = Config2StateGuard::new(Config2::default());
        let legacy = test_key_pair();
        let password = test_permanent_password("legacy-password");
        write_profile_with_secrets(&legacy, &password, "legacy-2fa");
        let before = Config::load_::<Config>("");

        // The holder never takes its own secrets out of its files
        assert!(!Config::remove_secrets_from_files());
        let found = Config::secrets_in_files().expect("the files hold secrets");
        assert!(found.key_pair == Some(legacy.clone()));

        Config::set_holds_secrets(false);
        let found = Config::secrets_in_files().expect("the files hold secrets");
        assert!(found.key_pair == Some(legacy));
        assert!(
            found.permanent_password == Some(password.clone()),
            "the stored permanent password was not found as the holder stores it"
        );
        assert_eq!(
            found.options.get(keys::OPTION_2FA).map(String::as_str),
            Some("legacy-2fa")
        );
        assert!(Config::remove_secrets_from_files());
        assert!(Config::secrets_in_files().is_none());
        let after = Config::load_::<Config>("");
        assert!(after.key_pair == KeyPair::default(), "the public key stayed");
        assert!(after.password.is_empty(), "the stored password stayed");
        assert_eq!(after.id, before.id);
        assert_eq!(after.enc_id, before.enc_id);
        assert_eq!(after.salt, password.1);
        let after2 = Config::load_::<Config2>("2");
        assert!(!after2.options.contains_key(keys::OPTION_2FA));
        assert_eq!(
            after2.options.get("custom-rendezvous-server").map(String::as_str),
            Some("example.org")
        );
        assert!(!Config::remove_secrets_from_files());
    }

    #[test]
    fn test_the_holder_takes_handed_over_secrets_only_when_it_has_none() {
        let _guard = config_state_test_lock();
        let _file_guard = ConfigFileRestoreGuard::new(Config::file());
        let _file2_guard = ConfigFileRestoreGuard::new(Config2::file());
        let _key_guard = KeyPairCacheGuard::new();
        let _holder_guard = SecretsHolderGuard;
        let mut confirmed = Config::default();
        confirmed.key_confirmed = true;
        Config::store_(&confirmed, "");
        Config::store_(&Config2::default(), "2");
        let _state_guard = ConfigStateTestGuard::new(confirmed, HashMap::new());
        let _state2_guard = Config2StateGuard::new(Config2::default());

        let mut mismatched = test_key_pair();
        mismatched.1 = test_key_pair().1;
        assert!(!Config::adopt_key_pair_if_none(mismatched));
        assert!(!Config::adopt_key_pair_if_none((vec![1u8; 64], vec![2u8; 32])));
        assert!(stored_key_pair().0.is_empty());

        let handed = test_key_pair();
        assert!(Config::adopt_key_pair_if_none(handed.clone()));
        assert!(Config::get_key_pair() == handed);
        assert!(stored_key_pair() == handed);
        // Registered once, so the server compares it with the key it holds
        assert!(!Config::get_key_confirmed());

        assert!(!Config::adopt_key_pair_if_none(test_key_pair()));
        assert!(Config::get_key_pair() == handed);
        assert!(stored_key_pair() == handed);

        let first = test_permanent_password("first-password");
        let second = test_permanent_password("second-password");
        assert!(!Config::adopt_permanent_password_if_none("not-a-storage", &first.1));
        assert!(!Config::has_local_permanent_password());
        assert!(Config::adopt_permanent_password_if_none(&first.0, &first.1));
        assert!(Config::get_local_permanent_password_storage_and_salt() == first);
        assert!(!Config::adopt_permanent_password_if_none(&second.0, &second.1));
        assert!(
            Config::get_local_permanent_password_storage_and_salt() == first,
            "a handed-over password replaced the holder's own"
        );

        assert!(!Config::adopt_secret_option_if_none("custom-rendezvous-server", "x"));
        assert!(Config::adopt_secret_option_if_none(keys::OPTION_2FA, "first-2fa"));
        assert!(!Config::adopt_secret_option_if_none(keys::OPTION_2FA, "second-2fa"));
        assert_eq!(Config::get_option(keys::OPTION_2FA), "first-2fa");

        // A process that does not hold the secrets takes none
        Config::store_(&Config::default(), "");
        Config::store_(&Config2::default(), "2");
        *KEY_PAIR.lock().unwrap() = None;
        *CONFIG.write().unwrap() = Config::default();
        *CONFIG2.write().unwrap() = Config2::default();
        Config::set_holds_secrets(false);
        assert!(!Config::adopt_key_pair_if_none(test_key_pair()));
        assert!(!Config::adopt_permanent_password_if_none(&first.0, &first.1));
        assert!(!Config::adopt_secret_option_if_none(keys::OPTION_2FA, "first-2fa"));
        assert!(Config::secrets_in_files().is_none());
    }

    // The unlock PIN stays with the process that holds the device's
    // secrets, which checks it: the person's processes never get it over
    // IPC and keep no copy, so none of them can read it and unlock the
    // settings with it (neodeskapp/neodesk#439)
    #[test]
    fn test_the_unlock_pin_stays_with_the_holder() {
        let _guard = config_state_test_lock();
        let _file_guard = ConfigFileRestoreGuard::new(Config::file());
        let _file2_guard = ConfigFileRestoreGuard::new(Config2::file());
        let _key_guard = KeyPairCacheGuard::new();
        let _holder_guard = SecretsHolderGuard;
        let _state_guard = ConfigStateTestGuard::new(Config::default(), HashMap::new());
        let _state2_guard = Config2StateGuard::new(Config2::default());
        Config::store_(&Config2::default(), "2");

        Config::set_unlock_pin("4321");
        assert_eq!(Config::get_unlock_pin(), "4321");
        assert_eq!(
            Config2::get_for_other_process().unlock_pin,
            "",
            "the config2 for another process carries the unlock PIN"
        );
        let mut sent = Config2::get_for_other_process();
        sent.unlock_pin = "0000".to_owned();
        Config2::set_from_other_process(sent);
        assert_eq!(
            Config::get_unlock_pin(),
            "4321",
            "a config2 from another process changed the unlock PIN"
        );
        Config2::set_from_other_process(Config2::get_for_other_process());
        assert_eq!(
            Config::get_unlock_pin(),
            "4321",
            "a config2 from another process removed the unlock PIN"
        );

        // A copy an older version left in the person's profile is not
        // kept in memory; it stays in the file until the holder took it
        // (neodeskapp/neodesk#680)
        let mut stored = Config2::default();
        stored.unlock_pin = "4321".to_owned();
        Config::store_(&stored, "2");
        Config::set_holds_secrets(false);
        assert_eq!(Config::get_unlock_pin(), "", "the PIN stayed in memory");
        *CONFIG2.write().unwrap() = Config2::load();
        assert_eq!(Config::get_unlock_pin(), "", "loading kept the PIN");
        assert_eq!(
            Config::secrets_in_files().and_then(|s| s.unlock_pin).as_deref(),
            Some("4321"),
            "the PIN left the file before the holder took it"
        );

        // And it takes none
        Config::set_unlock_pin("5678");
        let mut synced = Config2::get();
        synced.unlock_pin = "5678".to_owned();
        Config2::set(synced);
        assert_eq!(Config::get_unlock_pin(), "");
        assert_eq!(
            Config::secrets_in_files().and_then(|s| s.unlock_pin).as_deref(),
            Some("4321"),
            "storing changed the PIN in the file"
        );
        assert!(Config::remove_secrets_from_files());
        assert_eq!(Config::load_::<Config2>("2").unlock_pin, "");
    }

    // A Mac that comes from 1.5.0 has the unlock PIN only in the person's
    // settings file: 1.5.0's root service never ran. The person's session
    // host hands it to the root service with the key, which takes it when
    // it has none, and only then does it leave the file
    // (neodeskapp/neodesk#680)
    #[test]
    fn test_an_unlock_pin_in_the_profile_reaches_a_holder_without_one() {
        let _guard = config_state_test_lock();
        let _file = ConfigFileRestoreGuard::new(Config::file());
        let _file2 = ConfigFileRestoreGuard::new(Config2::file());
        let _key = KeyPairCacheGuard::new();
        let _holder_guard = SecretsHolderGuard;
        let _state = ConfigStateTestGuard::new(Config::default(), HashMap::new());
        let _state2 = Config2StateGuard::new(Config2::default());
        let _mode = ClearMemoryMode;
        let key = test_key_pair();
        let password = test_permanent_password("legacy-password");
        write_profile_with_secrets(&key, &password, "legacy-2fa");
        // Stored as 1.5.0 stored it: encrypted
        *CONFIG2.write().unwrap() = Config2::load();
        Config::set_unlock_pin("2468");
        assert_ne!(Config::load_::<Config2>("2").unlock_pin, "2468");

        // The session host of the person's: the PIN is in neither its
        // memory nor gone from the file
        *CONFIG2.write().unwrap() = Config2::default();
        Config::hold_service_secrets_in_memory();
        *CONFIG2.write().unwrap() = Config2::load();
        assert_eq!(Config::get_unlock_pin(), "", "the session host holds the PIN");
        let found = Config::secrets_in_files().expect("the files hold secrets");
        assert_eq!(
            found.unlock_pin.as_deref(),
            Some("2468"),
            "the PIN of the profile is not handed over"
        );
        assert!(!format!("{found:?}").contains("2468"), "the PIN shows in a log line");

        // The root service without a PIN takes it, one with a PIN keeps its own
        MEMORY_SECRETS.store(false, std::sync::atomic::Ordering::SeqCst);
        Config::set_holds_secrets(false);
        assert!(!Config::adopt_unlock_pin_if_none("2468"), "a process that does not hold the secrets took it");
        Config::set_holds_secrets(true);
        let profile = Config::load_::<Config2>("2");
        Config::store_(&Config2::default(), "2");
        *CONFIG2.write().unwrap() = Config2::default();
        assert!(!Config::adopt_unlock_pin_if_none(""));
        assert!(Config::adopt_unlock_pin_if_none("2468"));
        assert_eq!(Config::get_unlock_pin(), "2468");
        assert!(!Config::adopt_unlock_pin_if_none("0000"));
        assert_eq!(Config::get_unlock_pin(), "2468", "a handed-over PIN replaced the holder's own");

        // Once the holder took it, the profile's copy leaves the file
        Config::store_(&profile, "2");
        Config::hold_service_secrets_in_memory();
        assert!(Config::remove_secrets_from_files());
        assert_eq!(Config::load_::<Config2>("2").unlock_pin, "");
        assert!(Config::secrets_in_files().map_or(true, |s| s.unlock_pin.is_none()));
    }

    // What the root service on Linux and macOS keeps of a config the
    // person's processes send it, without the rights of Unlock
    // (neodeskapp/neodesk#542)
    #[test]
    fn test_the_locked_fields_stay_as_this_process_has_them() {
        let _guard = config_state_test_lock();
        let _file_guard = ConfigFileRestoreGuard::new(Config::file());
        let _file2_guard = ConfigFileRestoreGuard::new(Config2::file());
        let _key_guard = KeyPairCacheGuard::new();
        let _state_guard = ConfigStateTestGuard::new(Config::default(), HashMap::new());
        let _state2_guard = Config2StateGuard::new(Config2::default());
        Config::set_id("123456789");
        Config::set_unlock_pin("4321");
        let own_password = test_permanent_password("own-password");
        Config::set_permanent_password_storage_for_sync(&own_password.0, &own_password.1).unwrap();

        let mut sent = Config::get();
        let mut sent2 = Config2::get();
        assert!(
            !Config::keep_locked_fields(&mut sent, &mut sent2),
            "nothing was changed"
        );

        let planted = test_permanent_password("planted-password");
        sent.id = "987654321".to_owned();
        sent.password = planted.0.clone();
        sent.salt = planted.1.clone();
        sent.key_confirmed = !sent.key_confirmed;
        sent2.unlock_pin = "0000".to_owned();
        sent2.socks = Some(Socks5Server {
            proxy: "socks5://evil.example:1080".to_owned(),
            ..Default::default()
        });
        sent2
            .options
            .insert("custom-rendezvous-server".to_owned(), "x".to_owned());
        assert!(Config::keep_locked_fields(&mut sent, &mut sent2));
        assert_eq!(sent.id, "123456789", "the ID changed");
        assert!(
            sent.password == own_password.0 && sent.salt == own_password.1,
            "the password changed"
        );
        assert_eq!(sent2.unlock_pin, "4321", "the unlock PIN changed");
        assert_eq!(sent2.socks, None, "the proxy changed");
        // The rest is the caller's to decide
        assert_eq!(sent.key_confirmed, !Config::get().key_confirmed);
        assert_eq!(
            sent2.options.get("custom-rendezvous-server").map(String::as_str),
            Some("x")
        );
    }

    #[test]
    fn test_another_process_can_neither_read_nor_write_host_options() {
        let _guard = config_state_test_lock();
        let _file2_guard = ConfigFileRestoreGuard::new(Config2::file());
        let _state2_guard = Config2StateGuard::new(Config2::default());
        let own = r#"{"path":"SYSTEM\\own","key":"Recent"}"#;
        Config::set_option(keys::OPTION_REG_RECOVERY.to_owned(), own.to_owned());
        Config::set_option("custom-rendezvous-server".to_owned(), "example.org".to_owned());

        assert!(!Config::get_options_for_other_process().contains_key(keys::OPTION_REG_RECOVERY));
        assert!(!Config2::get_for_other_process()
            .options
            .contains_key(keys::OPTION_REG_RECOVERY));

        let planted = r#"{"path":"SOFTWARE\\planted","key":"Run"}"#;
        let mut options = Config::get_options_for_other_process();
        options.insert(keys::OPTION_REG_RECOVERY.to_owned(), planted.to_owned());
        options.insert("custom-rendezvous-server".to_owned(), "other.example.org".to_owned());
        Config::set_options_from_other_process(options);
        assert_eq!(Config::get_option(keys::OPTION_REG_RECOVERY), own);
        assert_eq!(Config::get_option("custom-rendezvous-server"), "other.example.org");

        let mut config2 = Config2::get_for_other_process();
        config2
            .options
            .insert(keys::OPTION_REG_RECOVERY.to_owned(), planted.to_owned());
        Config2::set_from_other_process(config2);
        assert_eq!(Config::get_option(keys::OPTION_REG_RECOVERY), own);

        // Absent stays absent: a stale copy can't bring one back
        Config::set_option(keys::OPTION_REG_RECOVERY.to_owned(), String::new());
        let mut options = Config::get_options_for_other_process();
        options.insert(keys::OPTION_REG_RECOVERY.to_owned(), planted.to_owned());
        Config::set_options_from_other_process(options);
        assert_eq!(Config::get_option(keys::OPTION_REG_RECOVERY), "");
        let mut config2 = Config2::get_for_other_process();
        config2
            .options
            .insert(keys::OPTION_REG_RECOVERY.to_owned(), planted.to_owned());
        Config2::set_from_other_process(config2);
        assert_eq!(Config::get_option(keys::OPTION_REG_RECOVERY), "");

        // The process that keeps it still writes it
        Config::set_option(keys::OPTION_REG_RECOVERY.to_owned(), own.to_owned());
        assert_eq!(Config::get_option(keys::OPTION_REG_RECOVERY), own);
    }

    /// This process changes its record while another process keeps sending
    /// its options and its whole config: the other process's writes never
    /// put back an older record or bring back a cleared one.
    #[test]
    fn test_another_process_racing_this_one_never_changes_its_host_options() {
        use std::sync::{
            atomic::{AtomicBool, Ordering},
            Arc,
        };
        let _guard = config_state_test_lock();
        let _file2_guard = ConfigFileRestoreGuard::new(Config2::file());
        let _state2_guard = Config2StateGuard::new(Config2::default());
        const ROUNDS: usize = 3000;
        let record = |i: usize| match i % 3 {
            // Cleared every third round: absence has to stay absence too
            0 => String::new(),
            _ => format!(r#"{{"path":"SYSTEM\\set-{i}","key":"Recent"}}"#),
        };
        Config::set_option(keys::OPTION_REG_RECOVERY.to_owned(), record(0));
        let done = Arc::new(AtomicBool::new(false));
        let other = {
            let done = done.clone();
            std::thread::spawn(move || {
                let mut round = 0usize;
                while !done.load(Ordering::SeqCst) {
                    round += 1;
                    if round % 2 == 0 {
                        let mut options = Config::get_options_for_other_process();
                        options.insert("view-only".to_owned(), (round % 4 == 0).to_string());
                        Config::set_options_from_other_process(options);
                    } else {
                        Config2::set_from_other_process(Config2::get_for_other_process());
                    }
                }
            })
        };
        let mut changed = 0;
        for i in 1..=ROUNDS {
            let current = Config::get_option(keys::OPTION_REG_RECOVERY);
            if current != record(i - 1) {
                changed += 1;
            }
            Config::set_option(keys::OPTION_REG_RECOVERY.to_owned(), record(i));
        }
        done.store(true, Ordering::SeqCst);
        other.join().unwrap();
        assert_eq!(changed, 0, "another process changed this process's record");
        assert_eq!(Config::get_option(keys::OPTION_REG_RECOVERY), record(ROUNDS));
    }

    /// An install that imports a profile keeps the service's own record, or
    /// its absence: the profile's record never comes in.
    #[test]
    fn test_a_profile_import_keeps_the_service_s_host_options() {
        let _guard = config_state_test_lock();
        let _file_guard = ConfigFileRestoreGuard::new(Config::file());
        let _file2_guard = ConfigFileRestoreGuard::new(Config2::file());
        let planted = r#"{"path":"SOFTWARE\\planted","key":"Run"}"#;
        let own = r#"{"path":"SYSTEM\\own","key":"Recent"}"#;
        for service_record in [None, Some(own)] {
            let mut service = Config::default();
            service.id = "222222222".to_owned();
            Config::store_(&service, "");
            let mut service2 = Config2::default();
            if let Some(own) = service_record {
                service2
                    .options
                    .insert(keys::OPTION_REG_RECOVERY.to_owned(), own.to_owned());
            }
            Config::store_(&service2, "2");
            let (portable, mut portable2) = portable_run();
            portable2
                .options
                .insert(keys::OPTION_REG_RECOVERY.to_owned(), planted.to_owned());
            let profile = PortableProfile::new("host-options", &portable, &portable2);
            assert_eq!(
                Config::import_profile(&profile.file),
                ProfileImport::Imported {
                    config: true,
                    config2: true
                }
            );
            let after = Config::load_::<Config2>("2").options;
            assert_eq!(
                after.get(keys::OPTION_REG_RECOVERY).map(String::as_str),
                service_record,
                "the profile's record came in"
            );
            assert_eq!(
                after.get("custom-rendezvous-server").map(String::as_str),
                Some("portable.example.org"),
                "the rest of the profile's settings came in"
            );
        }
    }

    #[test]
    fn test_a_config_for_or_from_another_process_does_not_move_the_secrets() {
        let _guard = config_state_test_lock();
        let _file_guard = ConfigFileRestoreGuard::new(Config::file());
        let _file2_guard = ConfigFileRestoreGuard::new(Config2::file());
        let _key_guard = KeyPairCacheGuard::new();
        let _holder_guard = SecretsHolderGuard;
        let _state_guard = ConfigStateTestGuard::new(Config::default(), HashMap::new());
        let _state2_guard = Config2StateGuard::new(Config2::default());
        let own = test_key_pair();
        let own_password = test_permanent_password("own-password");
        write_profile_with_secrets(&own, &own_password, "own-2fa");
        *CONFIG.write().unwrap() = Config::load();
        *CONFIG2.write().unwrap() = Config2::load();

        let for_other = Config::get_for_other_process();
        assert!(
            for_other.key_pair == KeyPair::default(),
            "the config for another process carries the key pair"
        );
        assert!(
            for_other.password.is_empty(),
            "the config for another process carries the stored password"
        );
        assert!(!Config2::get_for_other_process()
            .options
            .contains_key(keys::OPTION_2FA));
        assert!(!Config::get_options_for_other_process().contains_key(keys::OPTION_2FA));
        assert_eq!(
            Config::get_options_for_other_process()
                .get("custom-rendezvous-server")
                .map(String::as_str),
            Some("example.org")
        );

        let planted_password = test_permanent_password("planted-password");
        let mut planted = Config::get();
        planted.key_pair = test_key_pair();
        planted.password = planted_password.0.clone();
        planted.salt = planted_password.1.clone();
        planted.key_confirmed = true;
        Config::set_from_other_process(planted);
        assert!(stored_key_pair() == own, "a key pair sent over IPC replaced the own");
        assert!(
            Config::get_local_permanent_password_storage_and_salt() == own_password,
            "a password sent over IPC replaced the own"
        );
        assert!(Config::get_key_confirmed(), "the rest of the config was not taken");

        let mut planted2 = Config2::get_for_other_process();
        planted2
            .options
            .insert("custom-rendezvous-server".to_owned(), "other.example.org".to_owned());
        Config2::set_from_other_process(planted2.clone());
        assert_eq!(Config::get_option(keys::OPTION_2FA), "own-2fa");
        assert_eq!(
            Config::get_option("custom-rendezvous-server"),
            "other.example.org"
        );
        planted2
            .options
            .insert(keys::OPTION_2FA.to_owned(), "planted-2fa".to_owned());
        Config2::set_from_other_process(planted2);
        assert_eq!(Config::get_option(keys::OPTION_2FA), "own-2fa");
        Config::set_options_from_other_process(Config::get_options_for_other_process());
        assert_eq!(
            Config::get_option(keys::OPTION_2FA),
            "own-2fa",
            "options from another process removed the 2FA secret"
        );

        // The root service on Linux and macOS keeps its key, and without a
        // key yet takes the one the person's server process sends on a
        // first start
        let mut sent = Config::get();
        sent.key_pair = test_key_pair();
        Config::set_from_user_server(sent);
        assert!(stored_key_pair() == own);
        Config::store_(&Config::default(), "");
        *KEY_PAIR.lock().unwrap() = None;
        *CONFIG.write().unwrap() = Config::default();
        let first = test_key_pair();
        let mut sent = Config::default();
        sent.key_pair = first.clone();
        Config::set_from_user_server(sent);
        assert!(stored_key_pair() == first);
    }

    /// Empties the cached key for packets.
    fn forget_packet_key() {
        *PACKET_KEY.lock().unwrap() = None;
    }

    #[test]
    fn test_the_key_for_packets_stays_with_the_devices_secrets() {
        let _guard = config_state_test_lock();
        let _file_guard = ConfigFileRestoreGuard::new(Config::file());
        let _file2_guard = ConfigFileRestoreGuard::new(Config2::file());
        let _key_guard = KeyPairCacheGuard::holding(test_key_pair());
        let _holder_guard = SecretsHolderGuard;
        Config::store_(&Config::default(), "");
        let _state_guard = ConfigStateTestGuard::new(Config::default(), HashMap::new());
        let _state2_guard = Config2StateGuard::new(Config2::default());
        let public = || Config::packet_key().map(|key| key.public_key().to_vec());
        forget_packet_key();

        let first = public().unwrap();
        let in_file = || Config::load_::<Config>("").packet_key;
        assert!(!in_file().is_empty());
        // The next start reads the same one
        forget_packet_key();
        *CONFIG.write().unwrap() = Config::load();
        assert_eq!(public(), Some(first.clone()));

        // No other process gets it or changes it
        assert!(Config::get_for_other_process().packet_key.is_empty());
        let mut planted = Config::get();
        planted.packet_key = "planted".to_owned();
        planted.key_confirmed = true;
        Config::set_from_other_process(planted.clone());
        Config::set_from_user_server(planted);
        assert_eq!(public(), Some(first.clone()));

        // A config without it does not write it away
        CONFIG.write().unwrap().packet_key.clear();
        Config::set_key_confirmed(false);
        assert!(!in_file().is_empty());
        assert_eq!(public(), Some(first.clone()));

        // A damaged one is replaced, and the new one stays
        CONFIG.write().unwrap().packet_key = "AAAA".to_owned();
        Config::store_(&Config { packet_key: "AAAA".to_owned(), ..Default::default() }, "");
        let second = public().unwrap();
        assert!(second != first);
        assert_eq!(public(), Some(second));

        // The person's window has none and leaves the file alone
        let before = in_file();
        Config::set_holds_secrets(false);
        assert!(Config::packet_key().is_none());
        Config::set_key_confirmed(true);
        assert_eq!(in_file(), before);
        assert!(Config::remove_secrets_from_files());
        assert!(in_file().is_empty());
    }

    #[test]
    fn test_a_session_host_gets_the_key_for_packets_from_the_service() {
        let _guard = config_state_test_lock();
        let _file_guard = ConfigFileRestoreGuard::new(Config::file());
        let _file2_guard = ConfigFileRestoreGuard::new(Config2::file());
        let _key_guard = KeyPairCacheGuard::holding(test_key_pair());
        let _mode = ClearMemoryMode;
        Config::store_(&Config::default(), "");
        let _state_guard = ConfigStateTestGuard::new(Config::default(), HashMap::new());
        let _state2_guard = Config2StateGuard::new(Config2::default());
        forget_packet_key();
        let config = Config::get_service_config().unwrap();
        let own = Config::packet_key().unwrap().public_key().to_vec();

        Config::store_(&Config::default(), "");
        forget_packet_key();
        Config::hold_service_secrets_in_memory();
        assert!(Config::packet_key().is_none(), "the host made its own");
        // A service of an older version sends none, and the host makes none
        let older = Config { packet_key: String::new(), ..config.clone() };
        assert!(Config::set_service_config(older, Config2::default()));
        assert!(Config::packet_key().is_none());
        assert!(Config::set_service_config(config, Config2::default()));
        assert_eq!(Config::packet_key().unwrap().public_key(), own);
        assert!(Config::load_::<Config>("").packet_key.is_empty(), "it is in the person's file");
    }

    /// A profile's config files from a portable run, with times that an
    /// install takes them by: newer than the service's, older than this
    /// program.
    struct PortableProfile {
        dir: PathBuf,
        file: PathBuf,
    }

    impl PortableProfile {
        fn new(name: &str, config: &Config, config2: &Config2) -> Self {
            let dir = tests_dir(name);
            let file = dir.join("NeoDesk Desktop.toml");
            let file2 = dir.join("NeoDesk Desktop2.toml");
            store_path(file.clone(), config).unwrap();
            store_path(file2.clone(), config2).unwrap();
            let before_this_program = crate::get_exe_time() - Duration::from_secs(60);
            for path in [&file, &file2] {
                set_modified(path, before_this_program);
            }
            for path in [Config::file(), Config2::file()] {
                if path.exists() {
                    set_modified(&path, SystemTime::UNIX_EPOCH + Duration::from_secs(86_400));
                }
            }
            Self { dir, file }
        }
    }

    impl Drop for PortableProfile {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.dir).ok();
        }
    }

    fn set_modified(path: &Path, time: SystemTime) {
        fs::File::options()
            .write(true)
            .open(path)
            .unwrap()
            .set_modified(time)
            .unwrap();
    }

    fn portable_run() -> (Config, Config2) {
        let mut config = Config::default();
        config.id = "111111111".to_owned();
        config.key_pair = test_key_pair();
        let mut config2 = Config2::default();
        config2.options.insert(
            "custom-rendezvous-server".to_owned(),
            "portable.example.org".to_owned(),
        );
        (config, config2)
    }

    // An install after a portable run never replaces the key the service's
    // folder holds (an update, or an install over the folder an uninstall
    // kept): the service keeps its whole config (L488).
    #[test]
    fn test_an_install_keeps_the_config_of_a_service_that_holds_a_key() {
        let _guard = config_state_test_lock();
        let _file_guard = ConfigFileRestoreGuard::new(Config::file());
        let _file2_guard = ConfigFileRestoreGuard::new(Config2::file());
        let mut service = Config::default();
        service.id = "222222222".to_owned();
        service.key_pair = test_key_pair();
        service.key_confirmed = true;
        Config::store_(&service, "");
        let mut service2 = Config2::default();
        service2.options.insert(
            "custom-rendezvous-server".to_owned(),
            "service.example.org".to_owned(),
        );
        Config::store_(&service2, "2");
        let (portable, portable2) = portable_run();
        let profile = PortableProfile::new("kept", &portable, &portable2);

        assert_eq!(
            Config::import_profile(&profile.file),
            ProfileImport::KeptServiceConfig
        );
        let after = Config::load_::<Config>("");
        assert!(
            after.key_pair == service.key_pair,
            "the install replaced the service's key"
        );
        assert_eq!(after.id, "222222222", "the install replaced the service's ID");
        assert!(after.key_confirmed);
        assert_eq!(
            Config::load_::<Config2>("2")
                .options
                .get("custom-rendezvous-server")
                .map(String::as_str),
            Some("service.example.org"),
            "the install replaced the service's settings"
        );
    }

    // A first install takes the portable run's ID, key and settings, so the
    // device the server knows stays the same (adopt if none).
    #[test]
    fn test_a_first_install_takes_the_portable_run_s_config() {
        let _guard = config_state_test_lock();
        let _file_guard = ConfigFileRestoreGuard::new(Config::file());
        let _file2_guard = ConfigFileRestoreGuard::new(Config2::file());
        let mut service = Config::default();
        service.id = "222222222".to_owned();
        Config::store_(&service, "");
        Config::store_(&Config2::default(), "2");
        let (portable, portable2) = portable_run();
        let profile = PortableProfile::new("first", &portable, &portable2);

        assert_eq!(
            Config::import_profile(&profile.file),
            ProfileImport::Imported {
                config: true,
                config2: true
            }
        );
        let after = Config::load_::<Config>("");
        assert!(after.key_pair == portable.key_pair);
        assert_eq!(after.id, "111111111");
        assert_eq!(
            Config::load_::<Config2>("2")
                .options
                .get("custom-rendezvous-server")
                .map(String::as_str),
            Some("portable.example.org")
        );

        // A profile without a key pair has nothing to take
        let mut keyless = portable.clone();
        keyless.key_pair = Default::default();
        let keyless = PortableProfile::new("keyless", &keyless, &portable2);
        assert_eq!(Config::import_profile(&keyless.file), ProfileImport::Empty);
    }

    #[test]
    fn test_set_does_not_convert_plaintext_permanent_password_to_storage_format_in_memory() {
        let mut cfg = Config::default();
        cfg.password = "legacy-secret".to_owned();
        cfg.salt = "".to_owned();

        with_config_and_hard_settings(Config::default(), HashMap::new(), || {
            assert!(Config::set(cfg));

            let updated = Config::get();
            assert!(!updated.password.starts_with(PASSWORD_ENC_VERSION));
            assert_eq!(updated.password, "legacy-secret");
            assert!(updated.salt.is_empty());
        });
    }

    #[test]
    fn test_set_keeps_plaintext_permanent_password_with_current_prefix_in_memory() {
        let mut cfg = Config::default();
        cfg.password = "01legacy-secret".to_owned();
        cfg.salt = "".to_owned();

        with_config_and_hard_settings(Config::default(), HashMap::new(), || {
            assert!(Config::set(cfg));

            let updated = Config::get();
            assert_eq!(updated.password, "01legacy-secret");
            assert!(updated.salt.is_empty());
        });
    }

    #[test]
    fn test_validate_or_decrypt_keeps_plaintext_permanent_password_with_current_prefix_and_long_base64(
    ) {
        let mut cfg = Config::default();
        let plain = "01".to_owned() + &base64::encode([42u8; 24], base64::Variant::Original);
        cfg.password = plain.clone();
        cfg.salt = "".to_owned();

        Config::validate_or_decrypt_permanent_password_storage(&mut cfg).unwrap();
        assert_eq!(cfg.password, plain);
        assert!(cfg.salt.is_empty());
    }

    #[test]
    fn test_permanent_password_sync_treats_same_encrypted_hash_as_unchanged() {
        let _guard = config_state_test_lock();
        let mut cfg = Config::default();
        cfg.salt = "salt123".to_owned();
        let h1 = compute_permanent_password_h1("p@ssw0rd", &cfg.salt);
        let encrypted_hash_storage =
            encode_permanent_password_encrypted_storage_from_h1(&h1).unwrap();
        cfg.password = encrypted_hash_storage.clone();
        Config::validate_or_decrypt_permanent_password_storage(&mut cfg).unwrap();

        assert!(!Config::apply_permanent_password_storage_for_sync(
            &mut cfg,
            &encrypted_hash_storage,
            "salt123"
        )
        .unwrap());
    }

    #[test]
    fn test_permanent_password_sync_stores_incoming_encrypted_hash_when_local_empty() {
        let _guard = config_state_test_lock();
        let salt = "salt123";
        let h1 = compute_permanent_password_h1("p@ssw0rd", salt);
        let incoming = encode_permanent_password_encrypted_storage_from_h1(&h1).unwrap();
        let mut cfg = Config::default();

        assert!(
            Config::apply_permanent_password_storage_for_sync(&mut cfg, &incoming, salt).unwrap()
        );
        assert_eq!(cfg.password, incoming);
        assert_eq!(cfg.salt, salt);
    }

    #[test]
    fn test_permanent_password_sync_rejects_non_current_storage_payloads() {
        let _guard = config_state_test_lock();
        let invalid_payload = vec![42u8; sodiumoxide::crypto::secretbox::MACBYTES + 1];
        let invalid_storage = PERMANENT_PASSWORD_ENC_VERSION.to_owned()
            + &base64::encode(invalid_payload, base64::Variant::Original);
        let encrypted_legacy_plaintext =
            encrypt_str_or_original("legacy-secret", PASSWORD_ENC_VERSION, ENCRYPT_MAX_LEN);

        let encrypted = crate::password_security::symmetric_crypt(b"not-a-hash", true).unwrap();
        let encrypted_non_hash = PERMANENT_PASSWORD_ENC_VERSION.to_owned()
            + &base64::encode(encrypted, base64::Variant::Original);
        for storage in [
            "00secret",
            &encrypted_legacy_plaintext,
            &invalid_storage,
            "01invalid",
            &encrypted_non_hash,
        ] {
            let mut cfg = Config::default();
            assert!(Config::apply_permanent_password_storage_for_sync(
                &mut cfg, storage, "salt123"
            )
            .is_err());
            assert!(cfg.password.is_empty());
            assert!(cfg.salt.is_empty());
        }

        let mut cfg = Config::default();
        cfg.password = invalid_storage.clone();
        cfg.salt = "salt123".to_owned();
        assert!(Config::apply_permanent_password_storage_for_sync(
            &mut cfg,
            &invalid_storage,
            "salt123"
        )
        .is_err());
        assert_eq!(cfg.password, invalid_storage);
        assert_eq!(cfg.salt, "salt123");
    }

    #[test]
    fn test_permanent_password_sync_rejects_non_empty_storage_without_salt() {
        let _guard = config_state_test_lock();
        let mut cfg = Config::default();
        let h1 = compute_permanent_password_h1("p@ssw0rd", "salt123");
        let incoming = encode_permanent_password_encrypted_storage_from_h1(&h1).unwrap();

        assert!(
            Config::apply_permanent_password_storage_for_sync(&mut cfg, &incoming, "").is_err()
        );
        assert!(cfg.password.is_empty());
        assert!(cfg.salt.is_empty());
    }

    #[test]
    fn test_permanent_password_sync_empty_storage_clears_existing_password() {
        let _guard = config_state_test_lock();
        let salt = "salt123";
        let h1 = compute_permanent_password_h1("p@ssw0rd", salt);
        let mut cfg = Config::default();
        cfg.password = encode_permanent_password_encrypted_storage_from_h1(&h1).unwrap();
        cfg.salt = salt.to_owned();

        assert!(Config::apply_permanent_password_storage_for_sync(&mut cfg, "", "").unwrap());
        assert!(cfg.password.is_empty());
        assert_eq!(cfg.salt, salt);
    }

    #[test]
    fn test_permanent_password_sync_empty_storage_uses_incoming_salt() {
        let _guard = config_state_test_lock();
        let old_salt = "old-salt";
        let h1 = compute_permanent_password_h1("p@ssw0rd", old_salt);
        let mut cfg = Config::default();
        cfg.password = encode_permanent_password_encrypted_storage_from_h1(&h1).unwrap();
        cfg.salt = old_salt.to_owned();

        assert!(
            Config::apply_permanent_password_storage_for_sync(&mut cfg, "", "new-salt").unwrap()
        );
        assert!(cfg.password.is_empty());
        assert_eq!(cfg.salt, "new-salt");
    }

    #[test]
    fn test_overwrite_settings() {
        let _guard = config_state_test_lock();
        DEFAULT_SETTINGS
            .write()
            .unwrap()
            .insert("b".to_string(), "a".to_string());
        DEFAULT_SETTINGS
            .write()
            .unwrap()
            .insert("c".to_string(), "a".to_string());
        CONFIG2
            .write()
            .unwrap()
            .options
            .insert("a".to_string(), "b".to_string());
        CONFIG2
            .write()
            .unwrap()
            .options
            .insert("b".to_string(), "b".to_string());
        OVERWRITE_SETTINGS
            .write()
            .unwrap()
            .insert("b".to_string(), "c".to_string());
        OVERWRITE_SETTINGS
            .write()
            .unwrap()
            .insert("c".to_string(), "f".to_string());
        OVERWRITE_SETTINGS
            .write()
            .unwrap()
            .insert("d".to_string(), "c".to_string());
        let mut res: HashMap<String, String> = Default::default();
        res.insert("b".to_owned(), "c".to_string());
        res.insert("d".to_owned(), "c".to_string());
        res.insert("c".to_owned(), "a".to_string());
        Config::purify_options(&mut res);
        assert!(res.len() == 0);
        res.insert("b".to_owned(), "c".to_string());
        res.insert("d".to_owned(), "c".to_string());
        res.insert("c".to_owned(), "a".to_string());
        res.insert("f".to_owned(), "a".to_string());
        Config::purify_options(&mut res);
        assert!(res.len() == 1);
        res.insert("b".to_owned(), "c".to_string());
        res.insert("d".to_owned(), "c".to_string());
        res.insert("c".to_owned(), "a".to_string());
        res.insert("f".to_owned(), "a".to_string());
        res.insert("e".to_owned(), "d".to_string());
        Config::purify_options(&mut res);
        assert!(res.len() == 2);
        res.insert("b".to_owned(), "c".to_string());
        res.insert("d".to_owned(), "c".to_string());
        res.insert("c".to_owned(), "a".to_string());
        res.insert("f".to_owned(), "a".to_string());
        res.insert("c".to_owned(), "d".to_string());
        res.insert("d".to_owned(), "cc".to_string());
        Config::purify_options(&mut res);
        DEFAULT_SETTINGS
            .write()
            .unwrap()
            .insert("f".to_string(), "c".to_string());
        Config::purify_options(&mut res);
        assert!(res.len() == 2);
        DEFAULT_SETTINGS
            .write()
            .unwrap()
            .insert("f".to_string(), "a".to_string());
        Config::purify_options(&mut res);
        assert!(res.len() == 1);
        let res = Config::get_options();
        assert!(res["a"] == "b");
        assert!(res["c"] == "f");
        assert!(res["b"] == "c");
        assert!(res["d"] == "c");
        assert!(Config::get_option("a") == "b");
        assert!(Config::get_option("c") == "f");
        assert!(Config::get_option("b") == "c");
        assert!(Config::get_option("d") == "c");
        DEFAULT_SETTINGS.write().unwrap().clear();
        OVERWRITE_SETTINGS.write().unwrap().clear();
        CONFIG2.write().unwrap().options.clear();

        DEFAULT_LOCAL_SETTINGS
            .write()
            .unwrap()
            .insert("b".to_string(), "a".to_string());
        DEFAULT_LOCAL_SETTINGS
            .write()
            .unwrap()
            .insert("c".to_string(), "a".to_string());
        LOCAL_CONFIG
            .write()
            .unwrap()
            .options
            .insert("a".to_string(), "b".to_string());
        LOCAL_CONFIG
            .write()
            .unwrap()
            .options
            .insert("b".to_string(), "b".to_string());
        OVERWRITE_LOCAL_SETTINGS
            .write()
            .unwrap()
            .insert("b".to_string(), "c".to_string());
        OVERWRITE_LOCAL_SETTINGS
            .write()
            .unwrap()
            .insert("d".to_string(), "c".to_string());
        assert!(LocalConfig::get_option("a") == "b");
        assert!(LocalConfig::get_option("c") == "a");
        assert!(LocalConfig::get_option("b") == "c");
        assert!(LocalConfig::get_option("d") == "c");
        DEFAULT_LOCAL_SETTINGS.write().unwrap().clear();
        OVERWRITE_LOCAL_SETTINGS.write().unwrap().clear();
        LOCAL_CONFIG.write().unwrap().options.clear();

        DEFAULT_DISPLAY_SETTINGS
            .write()
            .unwrap()
            .insert("b".to_string(), "a".to_string());
        DEFAULT_DISPLAY_SETTINGS
            .write()
            .unwrap()
            .insert("c".to_string(), "a".to_string());
        {
            // read() loads the file again once its copy is a second old,
            // which would drop what this test puts in: the copy counts as
            // fresh from here on
            let mut user_default = USER_DEFAULT_CONFIG.write().unwrap();
            // as after a slow test before this one
            user_default.1 = Instant::now() - Duration::from_secs(2);
            user_default.0.options.insert("a".to_string(), "b".to_string());
            user_default.0.options.insert("b".to_string(), "b".to_string());
            user_default.1 = Instant::now();
        }
        OVERWRITE_DISPLAY_SETTINGS
            .write()
            .unwrap()
            .insert("b".to_string(), "c".to_string());
        OVERWRITE_DISPLAY_SETTINGS
            .write()
            .unwrap()
            .insert("d".to_string(), "c".to_string());
        assert!(UserDefaultConfig::read("a") == "b");
        assert!(UserDefaultConfig::read("c") == "a");
        assert!(UserDefaultConfig::read("b") == "c");
        assert!(UserDefaultConfig::read("d") == "c");
        DEFAULT_DISPLAY_SETTINGS.write().unwrap().clear();
        OVERWRITE_DISPLAY_SETTINGS.write().unwrap().clear();
        LOCAL_CONFIG.write().unwrap().options.clear();
    }

    #[test]
    fn test_config_deserialize() {
        let wrong_type_str = r#"
        id = true
        enc_id = []
        password = 1
        salt = "123456"
        key_pair = {}
        key_confirmed = "1"
        keys_confirmed = 1
        "#;
        let cfg = toml::from_str::<Config>(wrong_type_str);
        assert_eq!(
            cfg,
            Ok(Config {
                salt: "123456".to_string(),
                ..Default::default()
            })
        );

        let wrong_field_str = r#"
        hello = "world"
        key_confirmed = true
        "#;
        let cfg = toml::from_str::<Config>(wrong_field_str);
        assert_eq!(
            cfg,
            Ok(Config {
                key_confirmed: true,
                ..Default::default()
            })
        );
    }

    #[test]
    fn test_peer_config_deserialize() {
        let _guard = config_state_test_lock();
        let default_peer_config = toml::from_str::<PeerConfig>("").unwrap();
        // test custom_resolution
        {
            let wrong_type_str = r#"
            view_style = "adaptive"
            scroll_style = "scrollbar"
            custom_resolutions = true
            "#;
            let mut cfg_to_compare = default_peer_config.clone();
            cfg_to_compare.view_style = "adaptive".to_string();
            cfg_to_compare.scroll_style = "scrollbar".to_string();
            let cfg = toml::from_str::<PeerConfig>(wrong_type_str);
            assert_eq!(cfg, Ok(cfg_to_compare), "Failed to test wrong_type_str");

            let wrong_type_str = r#"
            view_style = "adaptive"
            scroll_style = "scrollbar"
            [custom_resolutions.0]
            w = "1920"
            h = 1080
            "#;
            let mut cfg_to_compare = default_peer_config.clone();
            cfg_to_compare.view_style = "adaptive".to_string();
            cfg_to_compare.scroll_style = "scrollbar".to_string();
            let cfg = toml::from_str::<PeerConfig>(wrong_type_str);
            assert_eq!(cfg, Ok(cfg_to_compare), "Failed to test wrong_type_str");

            let wrong_field_str = r#"
            [custom_resolutions.0]
            w = 1920
            h = 1080
            hello = "world"
            [ui_flutter]
            "#;
            let mut cfg_to_compare = default_peer_config.clone();
            cfg_to_compare.custom_resolutions =
                HashMap::from([("0".to_string(), Resolution { w: 1920, h: 1080 })]);
            let cfg = toml::from_str::<PeerConfig>(wrong_field_str);
            assert_eq!(cfg, Ok(cfg_to_compare), "Failed to test wrong_field_str");
        }
    }

    #[test]
    fn test_store_load() {
        let _guard = config_state_test_lock();
        let peerconfig_id = "123456789";
        let cfg: PeerConfig = Default::default();
        cfg.store(&peerconfig_id);
        assert_eq!(PeerConfig::load(&peerconfig_id), cfg);

        #[cfg(not(windows))]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                // ignore file type information by masking with 0o777 (see https://stackoverflow.com/a/50045872)
                fs::metadata(PeerConfig::path(&peerconfig_id))
                    .expect("reading metadata failed")
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
    }

    #[test]
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn test_uinput_ipc_path_is_shared_across_uids() {
        const ROOT_UID: u32 = 0;
        const USER_UID: u32 = 1000;

        let path_root = Config::ipc_path_for_uid(ROOT_UID, "_uinput_keyboard");
        let path_user = Config::ipc_path_for_uid(USER_UID, "_uinput_keyboard");
        assert_eq!(path_root, path_user);

        let app_name = EXE_NAME;
        assert!(
            path_root.starts_with(&format!("/tmp/{app_name}-service/")),
            "unexpected uinput ipc path: {}",
            path_root
        );

        let non_service_root = Config::ipc_path_for_uid(ROOT_UID, "");
        let non_service_user = Config::ipc_path_for_uid(USER_UID, "");
        assert_ne!(non_service_root, non_service_user);
    }

    #[test]
    #[cfg(not(windows))]
    fn a_root_process_keeps_the_owner_of_a_settings_file() {
        // Root storing a person's file keeps it theirs, root's stays root's
        assert_eq!(kept_owner(0, Some((501, 20))), Some((501, 20)));
        assert_eq!(kept_owner(0, Some((0, 0))), None);
        assert_eq!(kept_owner(501, Some((501, 20))), None);
        assert_eq!(kept_owner(0, None), None);
    }

    #[test]
    #[cfg(not(windows))]
    fn a_new_settings_file_takes_the_owner_of_the_nearest_folder_that_exists() {
        use std::os::unix::fs::MetadataExt;
        let dir = tests_dir("owner-near");
        let meta = fs::metadata(&dir).unwrap();
        // The app's folder and the one above it don't exist yet
        let file = dir.join("Preferences/sk.neode.NeoDesk-Companion/NeoDesk Companion.toml");
        assert_eq!(existing_owner(&file), Some((meta.uid(), meta.gid())));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    #[cfg(not(windows))]
    fn root_gives_the_folders_it_creates_to_the_person() {
        let dir = tests_dir("owner-folders");
        fs::create_dir_all(dir.join("Preferences")).unwrap();
        let app = dir.join("Preferences/sk.neode.NeoDesk-Companion/sub");
        let given = std::cell::RefCell::new(Vec::new());
        let me = existing_owner(&dir).unwrap();
        create_folders_with(&app, Some(me), |folder, uid, gid| {
            given.borrow_mut().push((folder.to_path_buf(), uid, gid));
            Ok(())
        })
        .unwrap();
        assert!(app.is_dir());
        assert_eq!(
            given.into_inner(),
            vec![
                (dir.join("Preferences/sk.neode.NeoDesk-Companion"), me.0, me.1),
                (app.clone(), me.0, me.1),
            ]
        );
        // Without an owner to keep it only creates them
        let other = dir.join("other/folder");
        create_folders_with(&other, None, |_, _, _| panic!("no owner to give")).unwrap();
        assert!(other.is_dir());
        let _ = fs::remove_dir_all(&dir);
    }

    /// The owner changes only on the file or folder itself: a link put in
    /// its place and a second name of someone else's file are refused.
    #[test]
    #[cfg(not(windows))]
    fn giving_refuses_links_and_files_with_a_second_name() {
        use std::os::unix::fs::MetadataExt;
        let dir = tests_dir("owner-give");
        fs::create_dir_all(dir.join("folder")).unwrap();
        let me = existing_owner(&dir).unwrap();
        let file = dir.join("file.toml");
        fs::write(&file, "a = 1").unwrap();
        give_created(&file, false, me.0, me.1).unwrap();
        give_created(&dir.join("folder"), true, me.0, me.1).unwrap();
        // A folder where a file was created, and the other way round
        assert!(give_created(&dir.join("folder"), false, me.0, me.1).is_err());
        assert!(give_created(&file, true, me.0, me.1).is_err());
        // A link to the file, and to the folder
        std::os::unix::fs::symlink(&file, dir.join("file-link")).unwrap();
        std::os::unix::fs::symlink(dir.join("folder"), dir.join("folder-link")).unwrap();
        assert!(give_created(&dir.join("file-link"), false, me.0, me.1).is_err());
        assert!(give_created(&dir.join("folder-link"), true, me.0, me.1).is_err());
        // A second name of the same content
        fs::hard_link(&file, dir.join("second-name.toml")).unwrap();
        assert_eq!(fs::metadata(&file).unwrap().nlink(), 2);
        assert!(give_created(&file, false, me.0, me.1).is_err());
        assert!(give_created(&dir.join("second-name.toml"), false, me.0, me.1).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    /// Needs root: `sudo` the test binary with this test's name.
    #[test]
    #[cfg(not(windows))]
    fn store_path_as_root_gives_a_new_folder_to_its_person() {
        use std::os::unix::fs::{chown, MetadataExt};
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        let nobody = 65534;
        let dir = tests_dir("owner-new");
        chown(&dir, Some(nobody), Some(nobody)).unwrap();
        // The person never ran the app: its folder is not there yet
        let folder = dir.join("sk.neode.NeoDesk-Companion");
        let file = folder.join("NeoDesk Companion.toml");
        store_path(file.clone(), Config::default()).unwrap();
        for path in [&folder, &file] {
            let meta = fs::metadata(path).unwrap();
            assert_eq!((meta.uid(), meta.gid()), (nobody, nobody), "{path:?}");
        }
        assert_eq!(fs::metadata(&file).unwrap().mode() & 0o777, 0o600);
        let _ = fs::remove_dir_all(&dir);
    }

    /// Needs root: `sudo` the test binary with this test's name.
    #[test]
    #[cfg(not(windows))]
    fn store_path_as_root_leaves_the_file_to_its_owner() {
        use std::os::unix::fs::{chown, MetadataExt};
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        let nobody = 65534;
        let dir = tests_dir("owner");
        chown(&dir, Some(nobody), Some(nobody)).unwrap();
        let file = dir.join("NeoDesk Desktop2.toml");
        fs::write(&file, "serial = 0\n").unwrap();
        chown(&file, Some(nobody), Some(nobody)).unwrap();
        let new = dir.join("NeoDesk Desktop_local.toml");
        store_path(file.clone(), Config2::default()).unwrap();
        store_path(new.clone(), LocalConfig::default()).unwrap();
        for path in [&file, &new] {
            let meta = fs::metadata(path).unwrap();
            assert_eq!((meta.uid(), meta.gid()), (nobody, nobody), "{path:?}");
            assert_eq!(meta.mode() & 0o777, 0o600, "{path:?}");
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
