use super::event::*;
use super::*;
use serde_json::Value as J;
use std::collections::{BTreeMap, BTreeSet};

pub(crate) fn ctx(file_names: bool) -> Context {
    Context {
        device_id: "123456789".to_owned(),
        host_name: "pc-01".to_owned(),
        os: "windows".to_owned(),
        product: Product::Companion,
        version: "1.6.0".to_owned(),
        rendezvous: "desk.example.com".to_owned(),
        relay: "desk.example.com:21117".to_owned(),
        api: "https://desk.example.com".to_owned(),
        file_names,
    }
}

fn via() -> Via {
    Via {
        route: Route::Relay,
        rendezvous: "desk.example.com:21116".to_owned(),
        relay: "desk.example.com:21117".to_owned(),
    }
}

fn session(kind: Option<SessionKind>) -> Session {
    Session {
        id: "5f0c6a1e2b7d4c3a9e8f7a6b5c4d3e2f".to_owned(),
        reference: "nds:0123456789abcdef0123456789abcdef".to_owned(),
        kind,
        peer: Peer {
            id: "987654321".to_owned(),
            name: "Ana's laptop".to_owned(),
            ip: "198.51.100.7".to_owned(),
        },
        via: via(),
    }
}

/// The variants of DeviceEvent as serde names them, read from serde's own
/// answer to an unknown variant: a new variant shows up here without
/// anybody listing it.
fn variants() -> Vec<String> {
    let err = serde_json::from_str::<DeviceEvent>("\"__none__\"").unwrap_err().to_string();
    let list = err.split("expected one of").nth(1).expect("serde lists the variants");
    list.split('`').skip(1).step_by(2).map(str::to_owned).collect()
}

/// The serde name of an event's variant.
fn variant_of(e: &DeviceEvent) -> String {
    match serde_json::to_value(e).unwrap() {
        J::String(s) => s,
        J::Object(m) => m.keys().next().unwrap().clone(),
        other => panic!("{}", other),
    }
}

/// The samples of a variant: the first has every field the variant has,
/// the others its other shapes. A variant without samples fails
/// every_variant_has_samples.
fn samples_of(variant: &str) -> Vec<DeviceEvent> {
    use DeviceEvent::*;
    let s = || session(Some(SessionKind::Remote));
    match variant {
        "session_started" => vec![
            SessionStarted(Start {
                session: s(),
                control: Some(true),
                let_in: LetIn::Unattended,
                second_factor: Some(SecondFactor::Totp),
                operator: "ana".to_owned(),
                target: "10.0.0.5:3389".to_owned(),
            }),
            SessionStarted(Start {
                session: Session {
                    via: Via {
                        route: Route::Direct,
                        rendezvous: String::new(),
                        relay: String::new(),
                    },
                    reference: String::new(),
                    ..s()
                },
                control: None,
                let_in: LetIn::Unknown,
                second_factor: None,
                operator: String::new(),
                target: String::new(),
            }),
        ],
        "session_ended" => vec![
            SessionEnded {
                session: s(),
                duration_s: 754,
                reason: EndReason::PeerLeft,
                connections: Some(12),
            },
            SessionEnded {
                session: s(),
                duration_s: 30,
                reason: EndReason::SessionHostStopped,
                connections: None,
            },
        ],
        "session_refused" => vec![
            SessionRefused {
                session: session(Some(SessionKind::File)),
                reason: Refusal::WrongPassword,
            },
            SessionRefused {
                session: session(None),
                reason: Refusal::IpNotAllowed,
            },
        ],
        "file_transfer" => vec![
            FileTransfer(event::FileTransfer {
                session: session(Some(SessionKind::File)),
                direction: Direction::Upload,
                result: TransferResult::Done,
                count: 3,
                bytes: Some(1_048_576),
                path: "C:\\Users\\ana\\Documents".to_owned(),
                largest: "report.pdf".to_owned(),
            }),
            FileTransfer(event::FileTransfer {
                session: session(Some(SessionKind::Remote)),
                direction: Direction::Download,
                result: TransferResult::Cancelled,
                count: 0,
                bytes: None,
                path: String::new(),
                largest: String::new(),
            }),
        ],
        "terminal_opened" => vec![
            TerminalOpened {
                session: session(Some(SessionKind::Terminal)),
                terminal_id: 0,
                ok: true,
            },
            TerminalOpened {
                session: session(Some(SessionKind::Terminal)),
                terminal_id: 2,
                ok: false,
            },
        ],
        "terminal_closed" => vec![TerminalClosed {
            session: session(Some(SessionKind::Terminal)),
            terminal_id: 0,
        }],
        "elevation" => vec![
            Elevation {
                session: s(),
                result: event::Elevation::Started,
            },
            Elevation {
                session: s(),
                result: event::Elevation::Failed,
            },
        ],
        "unattended_changed" => vec![
            UnattendedChanged(AccessChange::Password(PasswordChange::Set)),
            UnattendedChanged(AccessChange::Password(PasswordChange::Removed)),
            UnattendedChanged(AccessChange::ApproveMode {
                old: Some(ApproveMode::Password),
                new: Some(ApproveMode::Both),
            }),
            UnattendedChanged(AccessChange::VerificationMethod {
                old: Some(VerificationMethod::OneTimePassword),
                new: None,
            }),
            UnattendedChanged(AccessChange::ServerDecision {
                old: event::ServerDecision::Off,
            }),
        ],
        "server_changed" => vec![
            ServerChanged {
                setting: ServerSetting::RendezvousServer,
                old: "desk.example.com".to_owned(),
                new: "other.example.net:21116".to_owned(),
            },
            ServerChanged {
                setting: ServerSetting::ApiServer,
                old: String::new(),
                new: "https://desk.example.com".to_owned(),
            },
            ServerChanged {
                setting: ServerSetting::RelayServer,
                old: "desk.example.com".to_owned(),
                new: "not an address at all".to_owned(),
            },
        ],
        "audit_changed" => vec![
            AuditChanged {
                setting: AuditSetting::AuditFile,
                on: false,
            },
            AuditChanged {
                setting: AuditSetting::AuditFileNames,
                on: true,
            },
        ],
        "service_started" => vec![ServiceStarted],
        "service_stopped" => vec![ServiceStopped],
        "response_released" => vec![
            ResponseReleased { block: true, isolation: true },
            ResponseReleased { block: false, isolation: true },
            ResponseReleased { block: true, isolation: false },
        ],
        "dropped" => vec![Dropped { count: 12 }],
        other => panic!("no samples for the variant {}: add them here", other),
    }
}

pub(crate) fn samples() -> Vec<DeviceEvent> {
    variants().iter().flat_map(|v| samples_of(v)).collect()
}

const TIME: i64 = 1_796_465_700_123; // 2026-12-05T10:15:00.123Z
const ID: &str = "0b9f3c1e-6d2a-4f7b-9c8e-1a2b3c4d5e6f";

/// A sink in a fresh test folder whose base counts as trusted, and the
/// audit folder's path.
fn test_sink(name: &str) -> (std::path::PathBuf, std::path::PathBuf) {
    let base = file::tests_dir(name);
    std::fs::create_dir_all(&base).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let dir = base.join("audit");
    (base, dir)
}

fn sink_at(base: &std::path::Path, dir: &std::path::Path) -> FileSink {
    FileSink::new(dir.to_owned()).with_trust_base(base.to_owned())
}

/// A sink no line fits into, as on a full disk: the file is over its limit
/// and was rotated just now.
fn full_sink_at(base: &std::path::Path, dir: &std::path::Path) -> FileSink {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut sink = sink_at(base, dir).with_limits(1, 1, std::time::Duration::from_secs(3600));
    sink.locked(|w| w.folder().write_state("device-audit.rotated", now.to_string().as_bytes()))
        .unwrap();
    sink
}

fn record(event: &DeviceEvent) -> Record {
    Record {
        time_ms: TIME,
        event: event.clone(),
        forwarded: false,
    }
}

fn canonical(event: &DeviceEvent, names: bool) -> String {
    line(&record(event), &ctx(names), ID).unwrap()
}

/// Every leaf of a line as (dotted path, value).
fn leaves(line: &str) -> BTreeMap<String, J> {
    fn walk(prefix: &str, v: &J, out: &mut BTreeMap<String, J>) {
        match v {
            J::Object(m) => {
                assert!(!m.is_empty(), "{}: an empty block", prefix);
                for (k, v) in m {
                    let p = if prefix.is_empty() { k.clone() } else { format!("{prefix}.{k}") };
                    walk(&p, v, out);
                }
            }
            other => {
                assert!(out.insert(prefix.to_owned(), other.clone()).is_none());
            }
        }
    }
    let v: J = serde_json::from_str(line).expect("one JSON object");
    let mut out = BTreeMap::new();
    walk("", &v, &mut out);
    out
}

struct FieldDesc {
    kind: String,
    values: Vec<String>,
    time: bool,
}

struct Description {
    fields: BTreeMap<String, FieldDesc>,
    events: BTreeMap<String, (BTreeSet<String>, String, J)>,
}

fn description() -> Description {
    let d: J = serde_json::from_str(DESCRIPTION).expect("device-events.json is JSON");
    assert_eq!(d["schema"], 1);
    let mut fields = BTreeMap::new();
    for f in d["fields"].as_array().unwrap() {
        let path = f["path"].as_str().unwrap().to_owned();
        let kind = f["type"].as_str().unwrap().to_owned();
        assert!(kind == "string" || kind == "number", "{}: type {}", path, kind);
        let values = f["values"]
            .as_array()
            .map(|a| a.iter().map(|v| v.as_str().unwrap().to_owned()).collect())
            .unwrap_or_default();
        let time = f["time"].as_bool().unwrap_or(false);
        assert!(
            fields
                .insert(path.clone(), FieldDesc { kind, values, time })
                .is_none(),
            "{} twice",
            path
        );
    }
    let mut events = BTreeMap::new();
    for e in d["events"].as_array().unwrap() {
        let t = e["type"].as_str().unwrap().to_owned();
        let f: BTreeSet<String> = e["fields"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_owned())
            .collect();
        for p in &f {
            assert!(fields.contains_key(p), "{} lists {}, which the field table lacks", t, p);
        }
        let sample = e["sample"].as_str().unwrap().to_owned();
        assert!(events.insert(t.clone(), (f, sample, e.clone())).is_none(), "{} twice", t);
    }
    Description { fields, events }
}

/// The time form the server writes and its catalogue checks.
fn is_time(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 24
        && s.ends_with('Z')
        && b[4] == b'-'
        && b[7] == b'-'
        && b[10] == b'T'
        && b[13] == b':'
        && b[16] == b':'
        && b[19] == b'.'
        && b.iter()
            .enumerate()
            .all(|(i, c)| [4, 7, 10, 13, 16, 19, 23].contains(&i) || c.is_ascii_digit())
}

/// Checks one line against the description: every field it writes is in
/// the field table with that type and an allowed value, is listed for its
/// event type, and the required envelope is there.
fn check_line(d: &Description, line: &str) -> Result<(), String> {
    if line.len() >= MAX_LINE || line.contains('\n') {
        return Err(format!("line of {} bytes or with a line break", line.len()));
    }
    let l = leaves(line);
    let t = l
        .get("neodesk.event.type")
        .and_then(J::as_str)
        .ok_or("no event type")?
        .to_owned();
    let (listed, _, entry) = d.events.get(&t).ok_or_else(|| format!("{t}: not described"))?;
    for (k, want) in [("category", "category"), ("severity", "severity")] {
        if l.get(&format!("neodesk.event.{k}")) != Some(&entry[want]) {
            return Err(format!("{t}: {k} is not the described one"));
        }
    }
    for required in [
        "integration",
        "neodesk.schema",
        "neodesk.event.id",
        "neodesk.event.type",
        "neodesk.event.category",
        "neodesk.event.action",
        "neodesk.event.outcome",
        "neodesk.event.severity",
        "neodesk.event.time",
        "neodesk.event.origin",
        "neodesk.event.source",
    ] {
        if !l.contains_key(required) {
            return Err(format!("{t}: {required} missing"));
        }
    }
    for (path, value) in &l {
        let f = d
            .fields
            .get(path)
            .ok_or_else(|| format!("{t}: {path} is not in the field table"))?;
        if !listed.contains(path) {
            return Err(format!("{t}: writes {path}, which its description doesn't list"));
        }
        match (f.kind.as_str(), value) {
            ("string", J::String(s)) => {
                if s.is_empty() {
                    return Err(format!("{path}: an empty string"));
                }
                if !f.values.is_empty() && !f.values.contains(s) {
                    return Err(format!("{path}: {s:?} is not one of {:?}", f.values));
                }
                if f.time && !is_time(s) {
                    return Err(format!("{path}: {s:?} is not a time like 2026-12-05T10:15:00.123Z"));
                }
            }
            ("number", J::Number(n)) => {
                if !n.is_u64() {
                    return Err(format!("{path}: {n} is not a whole number"));
                }
                if !f.values.is_empty() && !f.values.contains(&n.to_string()) {
                    return Err(format!("{path}: {n} is not one of {:?}", f.values));
                }
            }
            (kind, other) => return Err(format!("{path}: {other} where a {kind} belongs")),
        }
    }
    Ok(())
}

#[test]
fn every_variant_has_samples() {
    let v = variants();
    assert!(v.len() >= 13, "{:?}", v);
    for name in &v {
        let s = samples_of(name);
        assert!(!s.is_empty());
        for e in s {
            assert_eq!(&variant_of(&e), name);
        }
    }
}

#[test]
fn every_line_follows_the_description() {
    let d = description();
    for e in samples() {
        for names in [false, true] {
            for forwarded in [false, true] {
                let mut r = record(&e);
                r.forwarded = forwarded;
                let l = line(&r, &ctx(names), ID).unwrap();
                check_line(&d, &l).unwrap_or_else(|err| panic!("{}\n{}", err, l));
            }
        }
    }
}

#[test]
fn the_description_has_every_type_and_a_current_sample_of_each() {
    let d = description();
    let mut seen = BTreeSet::new();
    for e in samples() {
        let t = e.type_name();
        if !seen.insert(t) {
            continue;
        }
        let (_, sample, _) = d.events.get(t).unwrap_or_else(|| panic!("{} is not described", t));
        assert_eq!(sample, &canonical(&e, true), "the sample of {} is out of date", t);
    }
    let described: BTreeSet<&str> = d.events.keys().map(String::as_str).collect();
    assert_eq!(described, seen, "a type is described that no event has");
}

#[test]
fn the_check_fails_on_a_field_of_another_type_or_not_described() {
    let d = description();
    let good = canonical(&samples_of("session_ended")[0], true);
    assert!(check_line(&d, &good).is_ok());
    let bad = [
        good.replace("\"duration_s\":754", "\"duration_s\":\"754\""),
        good.replace("\"route\":\"relay\"", "\"route\":\"tunnel\""),
        good.replace("\"from_ip\":", "\"from_address\":"),
        good.replace("\"origin\":\"device\"", "\"origin\":\"devices\""),
        good.replace(".123Z", "Z"),
    ];
    for b in bad {
        assert_ne!(b, good);
        assert!(check_line(&d, &b).is_err(), "should fail: {}", b);
    }
    let t = canonical(&DeviceEvent::ServiceStarted, true);
    let with_session = t.replacen("\"device\":{", "\"session\":{\"id\":\"x\"},\"device\":{", 1);
    assert!(check_line(&d, &with_session).is_err());
}

#[test]
fn the_envelope_says_where_the_line_comes_from_and_who_saw_it() {
    let l = leaves(&canonical(&DeviceEvent::ServiceStarted, false));
    let s = |p: &str| l[p].as_str().unwrap().to_owned();
    assert_eq!(s("integration"), "neodesk");
    assert_eq!(l["neodesk.schema"], 1);
    assert_eq!(s("neodesk.event.origin"), "device");
    assert_eq!(s("neodesk.event.observed_by"), "service");
    assert_eq!(s("neodesk.event.id"), ID);
    assert_eq!(s("neodesk.event.time"), "2026-12-05T10:15:00.123Z");
    assert_eq!(s("neodesk.event.action"), "client_service_started");
    assert_eq!(s("neodesk.device.product"), "companion");
    assert_eq!(s("neodesk.server.rendezvous"), "desk.example.com");
    assert_eq!(s("neodesk.server.relay"), "desk.example.com:21117");
    assert_eq!(s("neodesk.server.url"), "https://desk.example.com");
    let mut r = record(&samples_of("session_started")[0]);
    r.forwarded = true;
    let l = leaves(&line(&r, &ctx(false), ID).unwrap());
    assert_eq!(l["neodesk.event.observed_by"], "session_host");
}

#[test]
fn the_session_host_cannot_say_it_was_the_service() {
    // `forwarded` never travels: the writer sets it
    let mut r = record(&samples_of("session_started")[0]);
    r.forwarded = true;
    let wire = serde_json::to_string(&r).unwrap();
    assert!(!wire.contains("forwarded"));
    let back: Record = serde_json::from_str(&wire).unwrap();
    assert!(!back.forwarded);
    let injected = wire.replacen('{', "{\"forwarded\":true,", 1);
    assert!(!serde_json::from_str::<Record>(&injected).map_or(false, |r| r.forwarded));
}

#[test]
fn every_line_has_its_own_id() {
    let ids: BTreeSet<String> = (0..1000).map(|_| new_event_id()).collect();
    assert_eq!(ids.len(), 1000);
}

#[test]
fn file_names_only_with_the_switch_and_the_result_of_the_job() {
    let transfer = &samples_of("file_transfer")[0];
    let off = leaves(&canonical(transfer, false));
    assert!(!off.contains_key("neodesk.file.name"));
    assert!(!off.contains_key("neodesk.file.path"));
    assert_eq!(off["neodesk.file.count"], 3);
    assert_eq!(off["neodesk.file.size"], 1_048_576);
    assert_eq!(off["neodesk.event.reason"], "done");
    assert_eq!(off["neodesk.event.outcome"], "success");
    let on = leaves(&canonical(transfer, true));
    assert_eq!(on["neodesk.file.name"], "report.pdf");
    let cancelled = leaves(&canonical(&samples_of("file_transfer")[1], true));
    assert_eq!(cancelled["neodesk.event.outcome"], "failure");
    assert_eq!(cancelled["neodesk.event.reason"], "cancelled");
}

#[test]
fn the_password_change_never_carries_a_value() {
    let l = leaves(&canonical(
        &DeviceEvent::UnattendedChanged(AccessChange::Password(PasswordChange::Changed)),
        true,
    ));
    assert_eq!(l["neodesk.change.setting"], "permanent_password");
    assert_eq!(l["neodesk.change.action"], "changed");
    assert!(!l.contains_key("neodesk.change.old"));
    assert!(!l.contains_key("neodesk.change.new"));
}

/// neodeskapp/neodesk#1017: an administrator's clear of the server's
/// decision is written as the removal of the setting server_decision, with
/// the value before and nothing after.
#[test]
fn the_clear_of_the_servers_decision_says_what_it_removed() {
    for (old, text) in [(event::ServerDecision::Off, "off"), (event::ServerDecision::On, "on")] {
        let line = canonical(&DeviceEvent::UnattendedChanged(AccessChange::ServerDecision { old }), true);
        check_line(&description(), &line).unwrap();
        let l = leaves(&line);
        assert_eq!(l["neodesk.event.type"], "client.unattended_changed");
        assert_eq!(l["neodesk.change.setting"], "server_decision");
        assert_eq!(l["neodesk.change.action"], "removed");
        assert_eq!(l["neodesk.change.old"], text);
        assert!(!l.contains_key("neodesk.change.new"));
    }
    assert_eq!(event::ServerDecision::parse(" off "), Some(event::ServerDecision::Off));
    assert_eq!(event::ServerDecision::parse("on"), Some(event::ServerDecision::On));
    assert_eq!(event::ServerDecision::parse(""), None);
    assert_eq!(event::ServerDecision::parse("maybe"), None);
}

#[test]
fn settings_are_written_as_parsed_values() {
    assert_eq!(endpoint("desk.example.com").as_deref(), Some("desk.example.com"));
    assert_eq!(endpoint("desk.example.com:21116").as_deref(), Some("desk.example.com:21116"));
    assert_eq!(endpoint("https://desk.example.com/").as_deref(), Some("https://desk.example.com"));
    assert_eq!(endpoint("https://alice:hunter2@desk.example.com:8443/console?token=abc"), None);
    assert_eq!(endpoint("[2001:db8::1]:21116").as_deref(), Some("[2001:db8::1]:21116"));
    assert_eq!(endpoint("10.0.0.5").as_deref(), Some("10.0.0.5"));
    assert_eq!(endpoint("alice:pw@desk.example.com"), None);
    assert_eq!(endpoint("desk.example.com/path"), None);
    assert_eq!(endpoint("file:///etc/passwd"), None);
    assert_eq!(endpoint("not an address at all"), None);
    assert_eq!(endpoint("token=abc"), None);
    assert_eq!(endpoint("https://desk.example.com%2F%3Ftoken%3Dx"), None);
    assert_eq!(endpoint("-bad-.example.com"), None);
    assert_eq!(endpoint("desk.example.com:99999"), None);
    assert_eq!(endpoint("HTTPS://Desk.Example.com/").as_deref(), Some("https://desk.example.com"));
    // A server change keeps no credentials; one that doesn't parse says it
    // changed, without values
    let l = leaves(&canonical(
        &DeviceEvent::ServerChanged {
            setting: ServerSetting::ApiServer,
            old: "https://desk.example.com".to_owned(),
            new: "https://bob:secret@evil.example.net/x?token=t0ken".to_owned(),
        },
        true,
    ));
    assert_eq!(l["neodesk.change.action"], "changed");
    assert!(!l.contains_key("neodesk.change.new"), "a server value with credentials is not written");
    let l = leaves(&canonical(&samples_of("server_changed")[2], true));
    assert_eq!(l["neodesk.change.action"], "changed");
    assert!(!l.contains_key("neodesk.change.old") && !l.contains_key("neodesk.change.new"));
    assert_eq!(ApproveMode::parse("click"), Some(ApproveMode::Click));
    assert_eq!(ApproveMode::parse("hunter2"), None);
    assert_eq!(VerificationMethod::parse("use-permanent-password"), Some(VerificationMethod::PermanentPassword));
    let l = leaves(&canonical(&samples_of("unattended_changed")[3], true));
    assert_eq!(l["neodesk.change.old"], "one_time_password");
    assert!(!l.contains_key("neodesk.change.new"));
}

/// Names of fields that could carry a secret.
fn secret_name(path: &str) -> bool {
    let p = path.to_ascii_lowercase();
    [
        "password", "passwd", "secret", "token", "key", "otp", "code", "hash", "salt", "pin",
        "clipboard", "content", "input", "output", "data", "cookie", "credential", "private",
    ]
    .iter()
    .any(|w| p.split(|c| c == '.' || c == '_').any(|part| part == *w))
}

/// The fields that name a server: they carry only a host, a port and a
/// scheme.
fn server_field(path: &str, leaves: &BTreeMap<String, J>) -> bool {
    matches!(
        path,
        "neodesk.server.url"
            | "neodesk.server.rendezvous"
            | "neodesk.server.relay"
            | "neodesk.session.rendezvous_server"
            | "neodesk.session.relay_server"
    ) || ((path == "neodesk.change.old" || path == "neodesk.change.new")
        && leaves
            .get("neodesk.change.setting")
            .and_then(J::as_str)
            .map_or(false, |s| s.ends_with("_server")))
}

/// What may be in a server field: no user info, path, query, `=` or `%`.
fn server_value_ok(v: &str) -> bool {
    let rest = v.split_once("://").map_or(v, |(_, r)| r);
    !rest.contains(['@', '/', '?', '=', '%', '#', ' ', '\\']) && v.len() <= 300
}

/// Server values the way credentials end up in settings.
fn hostile_servers() -> Vec<String> {
    vec![
        "https://alice:SECRET@desk.example.com".into(),
        "alice:SECRET@desk.example.com:21116".into(),
        "https://desk.example.com/path?token=SECRET".into(),
        "desk.example.com/?token=SECRET".into(),
        "token=SECRET".into(),
        "https://desk.example.com%2F%3Ftoken%3DSECRET".into(),
        "desk%40example.com".into(),
        "https://desk.example.com:443#SECRET".into(),
        format!("https://{}.example.com", "a".repeat(5000)),
        format!("{}:21116", "SECRET-".repeat(100)),
        "[::1]:21116/SECRET".into(),
        "https://[::1]@SECRET".into(),
    ]
}

/// `e` with every server value it carries (in a session's servers and in
/// a server change) set to `v`.
fn with_server(e: &DeviceEvent, v: &str) -> DeviceEvent {
    let mut e = e.clone();
    let set = |s: &mut Session| {
        s.via.rendezvous = v.to_owned();
        s.via.relay = v.to_owned();
    };
    match &mut e {
        DeviceEvent::SessionStarted(st) => set(&mut st.session),
        DeviceEvent::SessionEnded { session, .. }
        | DeviceEvent::SessionRefused { session, .. }
        | DeviceEvent::TerminalOpened { session, .. }
        | DeviceEvent::TerminalClosed { session, .. }
        | DeviceEvent::Elevation { session, .. } => set(session),
        DeviceEvent::FileTransfer(t) => set(&mut t.session),
        DeviceEvent::ServerChanged { old, new, .. } => {
            *old = v.to_owned();
            *new = v.to_owned();
        }
        _ => {}
    }
    e
}

#[test]
fn no_server_field_can_carry_a_secret() {
    let d = description();
    let mut server_fields = BTreeSet::new();
    for v in hostile_servers() {
        let mut c = ctx(true);
        c.api = v.clone();
        c.rendezvous = v.clone();
        c.relay = v.clone();
        for e in samples() {
            let l = line(&record(&with_server(&e, &v)), &c, ID).unwrap();
            assert!(!l.contains("SECRET"), "{} reached {}", v, l);
            let leaves = leaves(&l);
            for (path, value) in &leaves {
                assert!(!secret_name(path), "{} could carry a secret", path);
                if server_field(path, &leaves) {
                    server_fields.insert(path.clone());
                    assert!(server_value_ok(value.as_str().unwrap()), "{} = {}", path, value);
                }
            }
        }
    }
    // A server that parses is still written, so the sweep saw the fields
    for e in samples() {
        let l = line(&record(&with_server(&e, "desk.example.com:21116")), &ctx(true), ID).unwrap();
        let leaves = leaves(&l);
        for (path, value) in &leaves {
            if server_field(path, &leaves) {
                server_fields.insert(path.clone());
                assert!(server_value_ok(value.as_str().unwrap()));
            }
        }
    }
    assert!(server_fields.len() >= 7, "{:?}", server_fields);
    for path in d.fields.keys() {
        assert!(!secret_name(path), "{} in device-events.json", path);
    }
}

#[test]
fn the_sweep_fails_on_a_server_value_that_isnt_one() {
    assert!(secret_name("neodesk.session.password"));
    assert!(!secret_name("neodesk.session.auth"));
    assert!(server_value_ok("https://desk.example.com:443"));
    assert!(server_value_ok("[2001:db8::1]:21116"));
    for bad in ["https://a:b@h", "h/x", "h?t=1", "h%40x", "x=y"] {
        assert!(!server_value_ok(bad), "{}", bad);
    }
}

#[test]
fn claimed_names_and_file_names_are_written_as_they_are() {
    let mut e = samples_of("file_transfer")[0].clone();
    if let DeviceEvent::FileTransfer(t) = &mut e {
        t.session.peer.name = "Ana ?key=x https://u:p@h".into();
        t.largest = "report?key=1.pdf".into();
    }
    let l = leaves(&canonical(&e, true));
    assert_eq!(l["neodesk.session.from_name"], "Ana ?key=x https://u:p@h");
    assert_eq!(l["neodesk.file.name"], "report?key=1.pdf");
}

#[test]
fn the_worst_texts_stay_under_the_line_limit_once_escaped() {
    // Quotes and backslashes take two bytes each in JSON
    let worst = "\"\\".repeat(5000) + "\u{0}\n";
    let e = DeviceEvent::FileTransfer(event::FileTransfer {
        session: Session {
            id: worst.clone(),
            reference: worst.clone(),
            kind: Some(SessionKind::File),
            peer: Peer {
                id: worst.clone(),
                name: worst.clone(),
                ip: worst.clone(),
            },
            via: Via {
                route: Route::Relay,
                rendezvous: worst.clone(),
                relay: worst.clone(),
            },
        },
        direction: Direction::Download,
        result: TransferResult::Done,
        count: 1,
        bytes: Some(MAX_NUMBER),
        path: worst.clone(),
        largest: worst.clone(),
    });
    let mut c = ctx(true);
    c.device_id = worst.clone();
    c.host_name = worst.clone();
    c.version = worst.clone();
    let l = line(&record(&e), &c, &worst).unwrap();
    assert!(l.len() < MAX_LINE, "{} bytes", l.len());
    let got = leaves(&l);
    assert_eq!(got["neodesk.event.truncated"], "yes");
    for (path, v) in &got {
        if let Some(s) = v.as_str() {
            let escaped = serde_json::to_string(s).unwrap().len() - 2;
            assert!(escaped <= MAX_VALUE, "{}: {} bytes escaped", path, escaped);
            assert!(!s.chars().any(char::is_control), "{}", path);
        }
    }
    assert_eq!(clip("ab\"c", 3), "ab");
}

#[test]
fn a_number_above_two_to_the_53_is_refused_not_clamped() {
    let mut e = samples_of("session_ended")[0].clone();
    if let DeviceEvent::SessionEnded { duration_s, .. } = &mut e {
        *duration_s = MAX_NUMBER + 1;
    }
    assert_eq!(line(&record(&e), &ctx(false), ID), Err(LineError::Number("duration_s")));
    if let DeviceEvent::SessionEnded { duration_s, .. } = &mut e {
        *duration_s = MAX_NUMBER;
    }
    assert!(line(&record(&e), &ctx(false), ID).is_ok());
    // The lost count has a field of its own
    let l = leaves(&canonical(&DeviceEvent::Dropped { count: 12 }, false));
    assert_eq!(l["neodesk.event.lost"], 12);
    assert!(!l.contains_key("neodesk.event.suppressed"));
}

#[test]
fn only_session_events_may_come_from_a_process_without_rights() {
    for e in samples() {
        let session = matches!(
            e.type_name(),
            "client.session.started"
                | "client.session.ended"
                | "client.session.refused"
                | "client.file_transfer"
                | "client.terminal.opened"
                | "client.terminal.closed"
                | "client.elevation"
                | "client.audit.dropped"
        );
        assert_eq!(e.may_be_forwarded(), session, "{}", e.type_name());
    }
}

#[test]
fn a_record_survives_the_trip_over_ipc() {
    for e in samples() {
        let r = record(&e);
        let wire = serde_json::to_string(&r).unwrap();
        assert_eq!(serde_json::from_str::<Record>(&wire).unwrap(), r);
    }
}

/// The types of the lines in a file, in order.
fn types_in(dir: &std::path::Path) -> Vec<String> {
    std::fs::read_to_string(dir.join(file::FILE_NAME))
        .unwrap_or_default()
        .lines()
        .map(|l| leaves(l)["neodesk.event.type"].as_str().unwrap().to_owned())
        .collect()
}

/// The counts of lost events the file reports.
fn lost_in(dir: &std::path::Path) -> Vec<u64> {
    std::fs::read_to_string(dir.join(file::FILE_NAME))
        .unwrap()
        .lines()
        .filter_map(|l| leaves(l).get("neodesk.event.lost").and_then(|n| n.as_u64()))
        .collect()
}

/// The count kept in the folder, as every version reads it.
fn kept_in(dir: &std::path::Path) -> u64 {
    std::fs::read_to_string(dir.join(LOST_NAME)).unwrap().trim().parse().unwrap()
}

fn switch_line(dir: &std::path::Path, n: usize) -> String {
    let text = std::fs::read_to_string(dir.join(file::FILE_NAME)).unwrap();
    let l = leaves(text.lines().nth(n).unwrap());
    l["neodesk.change.new"].as_str().unwrap().to_owned()
}

#[test]
fn the_writer_orders_the_switch_on_first_and_off_last() {
    use std::sync::{atomic::{AtomicBool, Ordering}, Arc};
    let (base, dir) = test_sink("switch");
    let on = Arc::new(AtomicBool::new(false));
    let s = on.clone();
    let mut w = FileDeliver::new(sink_at(&base, &dir), || ctx(false), move || s.load(Ordering::SeqCst));
    // Off: nothing written, no folder made
    let d = w.deliver(&[record(&DeviceEvent::ServiceStarted)]).unwrap();
    assert_eq!(d.handled, 1);
    assert!(!dir.exists(), "no folder while the file is off");
    // On: the "on" line first, also when the process was on before anybody
    // nudged the writer
    on.store(true, Ordering::SeqCst);
    w.deliver(&[record(&DeviceEvent::ServiceStarted), record(&samples_of("session_started")[0])]).unwrap();
    assert_eq!(types_in(&dir), ["client.audit_changed", "client.service.started", "client.session.started"]);
    assert_eq!(switch_line(&dir, 0), "on");
    // Off: what was handed over before goes in, then "off" is the last line
    on.store(false, Ordering::SeqCst);
    w.deliver(&[record(&samples_of("session_ended")[0])]).unwrap();
    // Late events, a count of lost ones, another process: nothing follows
    w.deliver(&[record(&DeviceEvent::Dropped { count: 3 }), record(&DeviceEvent::ServiceStopped)]).unwrap();
    let mut other = FileDeliver::new(sink_at(&base, &dir), || ctx(false), || false);
    other.deliver(&[record(&DeviceEvent::ServiceStopped)]).unwrap();
    let t = types_in(&dir);
    assert_eq!(t.last().unwrap(), "client.audit_changed");
    assert_eq!(switch_line(&dir, t.len() - 1), "off");
    assert_eq!(t.len(), 5);
    // A nudge record isn't written as such
    on.store(true, Ordering::SeqCst);
    w.deliver(&[record(&DeviceEvent::AuditChanged { setting: AuditSetting::AuditFile, on: true })]).unwrap();
    assert_eq!(types_in(&dir).len(), 6);
    assert_eq!(switch_line(&dir, 5), "on");
    std::fs::remove_dir_all(dir.parent().unwrap()).unwrap();
}

#[test]
fn a_first_batch_written_in_part_has_one_on_line() {
    let (base, dir) = test_sink("switch-part");
    // Room for the "on" line and one event
    let probe = canonical(&DeviceEvent::ServiceStarted, false).len() as u64;
    let sink = sink_at(&base, &dir).with_limits(3 * probe, 3 * probe, std::time::Duration::ZERO);
    let mut w = FileDeliver::new(sink, || ctx(false), || true);
    let started = record(&DeviceEvent::ServiceStarted);
    let d = w.deliver(&[started.clone(), started.clone(), started.clone()]).unwrap();
    assert!(d.handled < 3, "the batch fits whole");
    let mut w = FileDeliver::new(sink_at(&base, &dir), || ctx(false), || true);
    w.deliver(&[started]).unwrap();
    let on = types_in(&dir).iter().filter(|t| *t == "client.audit_changed").count();
    assert_eq!(on, 1);
    std::fs::remove_dir_all(&base).unwrap();
}

#[test]
fn the_writer_keeps_the_lost_count_in_the_folder() {
    let (base, dir) = test_sink("lost");
    let mut w = FileDeliver::new(sink_at(&base, &dir), || ctx(false), || true);
    w.deliver(&[record(&DeviceEvent::ServiceStarted)]).unwrap();
    w.save_lost(7);
    let mut next = FileDeliver::new(sink_at(&base, &dir), || ctx(false), || true);
    assert!(next.report_kept());
    assert_eq!(lost_in(&dir), [7]);
    assert_eq!(kept_in(&dir), 0);
    // A line that can't be written is counted, the others go in
    let mut bad = samples_of("session_ended")[0].clone();
    if let DeviceEvent::SessionEnded { duration_s, .. } = &mut bad {
        *duration_s = u64::MAX;
    }
    let d = w.deliver(&[record(&bad), record(&DeviceEvent::ServiceStopped)]).unwrap();
    assert_eq!((d.handled, d.lost), (2, 1));
    assert_eq!(types_in(&dir).last().unwrap(), "client.service.stopped");
    std::fs::remove_dir_all(dir.parent().unwrap()).unwrap();
}

#[test]
fn the_writer_reads_the_switch_under_its_lock() {
    use std::sync::{atomic::{AtomicUsize, Ordering}, Arc};
    let (base, dir) = test_sink("switch-lock");
    let mut first = FileDeliver::new(sink_at(&base, &dir), || ctx(false), || true);
    first.deliver(&[record(&DeviceEvent::ServiceStarted)]).unwrap();
    // Another writer switched the file off meanwhile; this process's first
    // look still says on, every later look off
    let mut other = FileDeliver::new(sink_at(&base, &dir), || ctx(false), || false);
    other.deliver(&[record(&DeviceEvent::ServiceStopped)]).unwrap();
    let looks = Arc::new(AtomicUsize::new(0));
    let l = looks.clone();
    let mut late = FileDeliver::new(sink_at(&base, &dir), || ctx(false), move || l.fetch_add(1, Ordering::SeqCst) == 0);
    late.deliver(&[record(&DeviceEvent::ServiceStarted)]).unwrap();
    let t = types_in(&dir);
    assert_eq!(switch_line(&dir, t.len() - 1), "off", "a stale look turned the file on again: {:?}", t);
    std::fs::remove_dir_all(&base).unwrap();
}

#[test]
fn the_lost_count_is_the_sum_over_the_writers() {
    let (base, dir) = test_sink("lost-sum");
    let mut a = FileDeliver::new(sink_at(&base, &dir), || ctx(false), || true);
    a.deliver(&[record(&DeviceEvent::ServiceStarted)]).unwrap();
    let mut b = FileDeliver::new(sink_at(&base, &dir), || ctx(false), || true);
    a.save_lost(3);
    b.save_lost(2);
    a.save_lost(0);
    let mut next = FileDeliver::new(sink_at(&base, &dir), || ctx(false), || true);
    assert!(next.report_kept());
    assert_eq!(lost_in(&dir), [2], "b's part stays when a reports its own");
    let mut last = FileDeliver::new(sink_at(&base, &dir), || ctx(false), || true);
    assert!(last.report_kept());
    assert_eq!(lost_in(&dir), [2], "reported once");
    std::fs::remove_dir_all(&base).unwrap();
}

#[test]
fn a_kept_count_stays_in_the_folder_until_its_line_is_written() {
    let wait = std::time::Duration::from_secs(30);
    let (base, dir) = test_sink("lost-kept");
    let mut w = FileDeliver::new(sink_at(&base, &dir), || ctx(false), || true);
    w.deliver(&[record(&DeviceEvent::ServiceStarted)]).unwrap();
    w.save_lost(7);
    // A process that can't write a line and loses nothing of its own
    let p = Pipeline::start(FileDeliver::new(full_sink_at(&base, &dir), || ctx(false), || true), 10);
    assert!(p.flush(wait));
    drop(p);
    assert!(lost_in(&dir).is_empty());
    let p = Pipeline::start(FileDeliver::new(sink_at(&base, &dir), || ctx(false), || true), 10);
    assert!(p.submit(record(&DeviceEvent::ServiceStopped)));
    assert!(p.flush(wait));
    assert_eq!(lost_in(&dir), [7]);
    assert_eq!(types_in(&dir).last().unwrap(), "client.service.stopped", "the count goes first");
    assert_eq!(kept_in(&dir), 0);
    std::fs::remove_dir_all(&base).unwrap();
}

#[test]
fn a_count_is_kept_where_no_new_file_can_be_made() {
    use file::tests::FAIL_NEW_STATE;
    let (base, dir) = test_sink("lost-in-place");
    let mut w = FileDeliver::new(sink_at(&base, &dir), || ctx(false), || true);
    w.deliver(&[record(&DeviceEvent::ServiceStarted)]).unwrap();
    FAIL_NEW_STATE.with(|f| f.set(true));
    assert!(w.save_lost(1200));
    assert_eq!(kept_in(&dir), 1200);
    assert!(w.save_lost(75));
    FAIL_NEW_STATE.with(|f| f.set(false));
    let mut next = FileDeliver::new(sink_at(&base, &dir), || ctx(false), || true);
    assert!(next.report_kept());
    assert_eq!(lost_in(&dir), [75]);
    std::fs::remove_dir_all(&base).unwrap();
}

#[test]
fn a_reported_count_is_taken_out_later_when_it_couldnt_be_at_once() {
    use file::tests::{FAIL_NEW_STATE, FAIL_OLD_STATE};
    let fail = |on: bool| {
        FAIL_NEW_STATE.with(|f| f.set(on));
        FAIL_OLD_STATE.with(|f| f.set(on));
    };
    let (base, dir) = test_sink("lost-owed");
    let mut w = FileDeliver::new(sink_at(&base, &dir), || ctx(false), || true);
    w.deliver(&[record(&DeviceEvent::ServiceStarted)]).unwrap();
    w.save_lost(7);
    let mut next = FileDeliver::new(sink_at(&base, &dir), || ctx(false), || true);
    fail(true);
    assert!(!next.report_kept());
    fail(false);
    assert_eq!((lost_in(&dir), kept_in(&dir)), (vec![7], 7));
    assert!(next.report_kept());
    assert_eq!((lost_in(&dir), kept_in(&dir)), (vec![7], 0));
    std::fs::remove_dir_all(&base).unwrap();
}

#[test]
fn processes_that_start_on_the_same_kept_count_report_it_once() {
    for b_first in [false, true].iter() {
        let (base, dir) = test_sink("lost-once");
        let mut w = FileDeliver::new(sink_at(&base, &dir), || ctx(false), || true);
        w.deliver(&[record(&DeviceEvent::ServiceStarted)]).unwrap();
        w.save_lost(7);
        let start = || FileDeliver::new(full_sink_at(&base, &dir), || ctx(false), || true);
        let (mut a, mut b) = (start(), start());
        assert!(!a.report_kept());
        assert!(!b.report_kept());
        // b loses events of its own meanwhile
        assert!(b.save_lost(500));
        a.sink = sink_at(&base, &dir);
        b.sink = sink_at(&base, &dir);
        let (first, second) = if *b_first { (&mut b, &mut a) } else { (&mut a, &mut b) };
        assert!(first.report_kept());
        assert!(second.report_kept());
        assert_eq!(lost_in(&dir), [7], "b first: {}", b_first);
        assert_eq!(kept_in(&dir), 500, "b's part stays");
        std::fs::remove_dir_all(&base).unwrap();
    }
}

#[test]
fn the_pipeline_writes_to_the_file() {
    let (base, dir) = test_sink("pipeline");
    let p = Pipeline::start(FileDeliver::new(sink_at(&base, &dir), || ctx(false), || true), 100);
    for e in samples() {
        if matches!(e, DeviceEvent::AuditChanged { setting: AuditSetting::AuditFile, .. }) {
            continue;
        }
        assert!(p.submit(Record::now(e)));
    }
    assert!(p.flush(std::time::Duration::from_secs(5)));
    let d = description();
    let text = std::fs::read_to_string(dir.join(file::FILE_NAME)).unwrap();
    for l in text.lines() {
        check_line(&d, l).unwrap();
    }
    assert_eq!(types_in(&dir)[0], "client.audit_changed");
    std::fs::remove_dir_all(dir.parent().unwrap()).unwrap();
}

/// Writes the samples of device-events.json: run with
/// `ND_WRITE_DEVICE_EVENTS=<path> cargo test print_samples -- --ignored`
/// after a change to the builder, and check the diff by hand. The field
/// table and the field lists are written by hand.
#[test]
#[ignore]
fn print_samples() {
    let mut seen = BTreeSet::new();
    let mut out = BTreeMap::new();
    for e in samples() {
        if seen.insert(e.type_name()) {
            out.insert(e.type_name(), canonical(&e, true));
        }
    }
    let mut fields: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
    for e in samples() {
        for names in [false, true] {
            for forwarded in [false, true] {
                let mut r = record(&e);
                r.forwarded = forwarded;
                fields
                    .entry(e.type_name())
                    .or_default()
                    .extend(leaves(&line(&r, &ctx(names), ID).unwrap()).into_keys());
            }
        }
    }
    let path = std::env::var("ND_WRITE_DEVICE_EVENTS").expect("ND_WRITE_DEVICE_EVENTS");
    let j = serde_json::json!({ "samples": out, "fields": fields });
    std::fs::write(path, serde_json::to_string_pretty(&j).unwrap()).unwrap();
}
