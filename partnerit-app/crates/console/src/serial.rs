//! Serial ports of the computer this core runs on: which there are, how a line is set up, and why a port could not be
//! opened.
//!
//! The library is `serial2-tokio` (BSD-2-Clause OR Apache-2.0): it needs no native library. `serialport`, the other
//! maintained one, finds its USB details through `libudev`, which would be one more system package of the .deb and .rpm;
//! the same details are plain files in `/sys` on Linux and values of the registry on Windows, read here.
//!
//! PartnerIT never changes who may use a port. When the account may not, [`OpenError::advice`] says what the person does.

use serde::Serialize;
use serial2_tokio::{CharSize, FlowControl, Parity, SerialPort, Settings, StopBits};
use std::path::{Path, PathBuf};

/// The speeds a window offers; any other from [`BAUD_MIN`] to [`BAUD_MAX`] may be typed.
pub const COMMON_BAUD: [u32; 12] = [1200, 2400, 4800, 9600, 19200, 38400, 57600, 115_200, 230_400, 460_800, 921_600, 1_500_000];
pub const BAUD_MIN: u32 = 50;
pub const BAUD_MAX: u32 = 12_000_000;
/// The speed of most consoles of network devices.
pub const DEFAULT_BAUD: u32 = 9600;

/// How the line is set up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Line {
    pub baud: u32,
    pub data_bits: u8,
    pub parity: LineParity,
    pub stop_bits: u8,
    pub flow: LineFlow,
    /// Whether the port signals "ready" to the device (DTR and RTS). Off for boards that take these lines for a reset.
    pub ready_lines: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineParity {
    None,
    Odd,
    Even,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineFlow {
    None,
    RtsCts,
    XonXoff,
}

impl Default for Line {
    fn default() -> Line {
        Line { baud: DEFAULT_BAUD, data_bits: 8, parity: LineParity::None, stop_bits: 1, flow: LineFlow::None, ready_lines: true }
    }
}

/// The settings as a person or an agent gives them; what is missing has the default.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LineRequest {
    pub baud: Option<i64>,
    pub data_bits: Option<i64>,
    pub parity: Option<String>,
    pub stop_bits: Option<i64>,
    pub flow: Option<String>,
    pub ready_lines: Option<bool>,
}

impl LineRequest {
    /// The checked settings, or the message that names the wrong value.
    pub fn line(&self) -> Result<Line, String> {
        use partnerit_tool_common::limits::{not_one_of, out_of_range};
        let mut l = Line::default();
        if let Some(b) = self.baud {
            l.baud = u32::try_from(b).ok().filter(|b| (BAUD_MIN..=BAUD_MAX).contains(b)).ok_or_else(|| {
                out_of_range("baud", b, BAUD_MIN, BAUD_MAX, "bits per second", "no serial port runs at another speed", "Ask the user for the speed of the device's console; most use 9600 or 115200.")
            })?;
        }
        if let Some(d) = self.data_bits {
            l.data_bits = u8::try_from(d).ok().filter(|d| (5..=8).contains(d)).ok_or_else(|| {
                out_of_range("data_bits", d, 5, 8, "", "a serial character has 5 to 8 bits", "Leave it out for 8, which almost every console uses.")
            })?;
        }
        if let Some(s) = self.stop_bits {
            l.stop_bits = u8::try_from(s).ok().filter(|s| (1..=2).contains(s)).ok_or_else(|| {
                out_of_range("stop_bits", s, 1, 2, "", "a serial character ends with 1 or 2 stop bits", "Leave it out for 1, which almost every console uses.")
            })?;
        }
        if let Some(p) = self.parity.as_deref() {
            l.parity = match p {
                "none" => LineParity::None,
                "odd" => LineParity::Odd,
                "even" => LineParity::Even,
                other => return Err(not_one_of("parity", partnerit_desktop_tools::shown(other), "none, odd, even", "a serial port has no other parity here")),
            };
        }
        if let Some(f) = self.flow.as_deref() {
            l.flow = match f {
                "none" => LineFlow::None,
                "rtscts" => LineFlow::RtsCts,
                "xonxoff" => LineFlow::XonXoff,
                other => return Err(not_one_of("flow", partnerit_desktop_tools::shown(other), "none, rtscts, xonxoff", "a serial port has no other flow control here")),
            };
        }
        l.ready_lines = self.ready_lines.unwrap_or(true);
        Ok(l)
    }
}

impl std::fmt::Display for Line {
    /// `9600 8N1`, with `rtscts` or `xonxoff` after it: the form of the knowledge base.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let p = match self.parity {
            LineParity::None => 'N',
            LineParity::Odd => 'O',
            LineParity::Even => 'E',
        };
        write!(f, "{} {}{p}{}", self.baud, self.data_bits, self.stop_bits)?;
        match self.flow {
            LineFlow::None => Ok(()),
            LineFlow::RtsCts => f.write_str(" rtscts"),
            LineFlow::XonXoff => f.write_str(" xonxoff"),
        }
    }
}

impl Line {
    /// Reads the form [`Line`] is shown in.
    pub fn parse(s: &str) -> Option<Line> {
        let mut words = s.split_whitespace();
        let baud = words.next()?.parse().ok()?;
        let shape: Vec<char> = words.next().unwrap_or("8N1").chars().collect();
        let [data, parity, stop] = shape.as_slice() else { return None };
        let parity = match parity.to_ascii_uppercase() {
            'N' => "none",
            'O' => "odd",
            'E' => "even",
            _ => return None,
        };
        let flow = words.next().map(str::to_string);
        if words.next().is_some() {
            return None;
        }
        LineRequest { baud: Some(baud), data_bits: data.to_digit(10).map(i64::from), parity: Some(parity.into()), stop_bits: stop.to_digit(10).map(i64::from), flow, ready_lines: None }.line().ok()
    }

    fn apply(&self, mut s: Settings) -> std::io::Result<Settings> {
        s.set_raw();
        s.set_baud_rate(self.baud)?;
        s.set_char_size(match self.data_bits {
            5 => CharSize::Bits5,
            6 => CharSize::Bits6,
            7 => CharSize::Bits7,
            _ => CharSize::Bits8,
        });
        s.set_parity(match self.parity {
            LineParity::None => Parity::None,
            LineParity::Odd => Parity::Odd,
            LineParity::Even => Parity::Even,
        });
        s.set_stop_bits(if self.stop_bits == 2 { StopBits::Two } else { StopBits::One });
        s.set_flow_control(match self.flow {
            LineFlow::None => FlowControl::None,
            LineFlow::RtsCts => FlowControl::RtsCts,
            LineFlow::XonXoff => FlowControl::XonXoff,
        });
        // Without HUPCL the kernel leaves DTR as it is when the port is closed: a board that resets on that line, or a
        // device that ends the login with it, keeps running.
        #[cfg(unix)]
        {
            s.as_termios_mut().c_cflag &= !libc::HUPCL;
        }
        Ok(s)
    }
}

// ---------------------------------------------------------------------------------------------------------------
// The list

/// One serial port, with what the system says about it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct PortInfo {
    /// The name that stays the same when the adapter is plugged in again: `/dev/serial/by-id/…` when there is one, else
    /// the device; `COM3` on Windows.
    pub port: String,
    /// The device the name leads to now: `/dev/ttyUSB0`, `COM3`.
    pub device: String,
    pub usb: Option<UsbInfo>,
    /// Whether this account may open it, as far as the system tells before the opening.
    pub allowed: bool,
    /// The group that may (Linux), when this account may not.
    pub group: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct UsbInfo {
    /// Four hexadecimal digits, as `lsusb` writes them.
    pub vendor_id: String,
    pub product_id: String,
    pub vendor: Option<String>,
    pub product: Option<String>,
    pub serial: Option<String>,
}

/// Text a USB device says about itself, for a list: no control characters, not endless.
fn said(s: &str) -> Option<String> {
    let s: String = s.trim().chars().filter(|c| !c.is_control()).take(80).collect();
    (!s.is_empty()).then_some(s)
}

/// Where the lists are read from (`/`, or a directory of a test).
#[cfg(target_os = "linux")]
fn list_under(root: &Path) -> Vec<PortInfo> {
    let read = |p: PathBuf| std::fs::read_to_string(p).ok().and_then(|s| said(&s));
    let (class, dev) = (root.join("sys/class/tty"), root.join("dev"));
    let mut stable: Vec<(PathBuf, PathBuf)> = Vec::new();
    for dir in ["serial/by-id", "serial/by-path"] {
        for e in std::fs::read_dir(dev.join(dir)).into_iter().flatten().flatten() {
            if let Ok(to) = std::fs::canonicalize(e.path()) {
                stable.push((to, e.path()));
            }
        }
    }
    let mut out = Vec::new();
    for e in std::fs::read_dir(&class).into_iter().flatten().flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        // A virtual console (`tty1`) has no `device`; the ports of the 8250 driver that are not there have type 0.
        if !e.path().join("device").exists() || read(e.path().join("type")).as_deref() == Some("0") {
            continue;
        }
        let device = dev.join(&name);
        if !device.exists() {
            continue;
        }
        let real = std::fs::canonicalize(&device).unwrap_or_else(|_| device.clone());
        // The USB device is some directories above its interface.
        let usb = std::fs::canonicalize(e.path().join("device")).ok().and_then(|d| {
            d.ancestors().take(6).find(|a| a.join("idVendor").exists()).map(|a| UsbInfo {
                vendor_id: read(a.join("idVendor")).unwrap_or_default(),
                product_id: read(a.join("idProduct")).unwrap_or_default(),
                vendor: read(a.join("manufacturer")),
                product: read(a.join("product")),
                serial: read(a.join("serial")),
            })
        });
        let shown = |p: &Path| Path::new("/").join(p.strip_prefix(root).unwrap_or(p)).to_string_lossy().into_owned();
        // `by-id` comes first in the list.
        let port = stable.iter().find(|(to, _)| *to == real).map_or_else(|| shown(&device), |(_, name)| shown(name));
        let allowed = may_open(&device);
        out.push(PortInfo { port, device: shown(&device), usb, allowed, group: (!allowed).then(|| group_of(&device)).flatten() });
    }
    // Adapters first: a workstation's built-in ports are rarely the console that is looked for.
    out.sort_by(|a, b| (a.usb.is_none(), &a.device).cmp(&(b.usb.is_none(), &b.device)));
    out
}

/// The serial ports there are now. Made anew at every call: an adapter comes and goes.
#[cfg(target_os = "linux")]
pub fn list() -> Vec<PortInfo> {
    list_under(Path::new("/"))
}

#[cfg(not(target_os = "linux"))]
pub fn list() -> Vec<PortInfo> {
    let mut out: Vec<PortInfo> = SerialPort::available_ports()
        .unwrap_or_default()
        .into_iter()
        .map(|p| {
            let name = p.to_string_lossy().into_owned();
            PortInfo { port: name.clone(), usb: usb_of(&name), device: name, allowed: true, group: None }
        })
        .collect();
    out.sort_by(|a, b| (a.usb.is_none(), a.device.len(), &a.device).cmp(&(b.usb.is_none(), b.device.len(), &b.device)));
    out
}

#[cfg(all(not(target_os = "linux"), not(windows)))]
fn usb_of(_port: &str) -> Option<UsbInfo> {
    None
}

/// Windows: the USB device behind a COM port, from the registry's list of devices
/// (`Enum\USB\VID_0403&PID_6001\<serial>\Device Parameters`, value `PortName`).
#[cfg(windows)]
fn usb_of(port: &str) -> Option<UsbInfo> {
    use registry::{string, subkeys};
    for (root, separator) in [(r"SYSTEM\CurrentControlSet\Enum\USB", '&'), (r"SYSTEM\CurrentControlSet\Enum\FTDIBUS", '+')] {
        for id in subkeys(root) {
            let part = |key: &str| id.split(separator).find_map(|p| p.strip_prefix(key)).map(|v| v.chars().take(4).collect::<String>().to_ascii_lowercase());
            let (Some(vendor_id), Some(product_id)) = (part("VID_"), part("PID_")) else { continue };
            for instance in subkeys(&format!(r"{root}\{id}")) {
                let at = format!(r"{root}\{id}\{instance}");
                if string(&format!(r"{at}\Device Parameters"), "PortName").is_none_or(|p| !p.eq_ignore_ascii_case(port)) {
                    continue;
                }
                // Driver files store some of these as `@file,-id;text`.
                let text = |v: &str| string(&at, v).and_then(|s| said(s.rsplit(';').next().unwrap_or(&s)));
                // An instance made by Windows itself has `&` in it and is no serial number of the device.
                let serial = if separator == '+' { id.split('+').nth(2).map(str::to_string) } else { Some(instance.clone()).filter(|i| !i.contains('&')) };
                return Some(UsbInfo { vendor_id, product_id, vendor: text("Mfg"), product: text("FriendlyName").or_else(|| text("DeviceDesc")), serial: serial.and_then(|s| said(&s)) });
            }
        }
    }
    None
}

#[cfg(windows)]
mod registry {
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{RegCloseKey, RegEnumKeyExW, RegGetValueW, RegOpenKeyExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ, RRF_RT_REG_SZ};

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain([0]).collect()
    }

    /// The names of the keys under `path` of the local machine; none when it cannot be read.
    pub fn subkeys(path: &str) -> Vec<String> {
        let mut out = Vec::new();
        let mut key: HKEY = std::ptr::null_mut();
        // SAFETY: `path` ends with a zero and `key` is a valid place for the handle, which is closed below.
        if unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, wide(path).as_ptr(), 0, KEY_READ, &mut key) } != ERROR_SUCCESS {
            return out;
        }
        for i in 0..4096 {
            let mut name = [0u16; 256];
            let mut len = name.len() as u32;
            // SAFETY: the buffer has `len` elements; the values that are not wanted are null, as the function allows.
            let r = unsafe { RegEnumKeyExW(key, i, name.as_mut_ptr(), &mut len, std::ptr::null(), std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut()) };
            if r != ERROR_SUCCESS {
                break;
            }
            out.push(String::from_utf16_lossy(&name[..(len as usize).min(name.len())]));
        }
        // SAFETY: `key` was opened above.
        unsafe { RegCloseKey(key) };
        out
    }

    /// A text value; `None` when it is not there or longer than 1 KiB.
    pub fn string(path: &str, value: &str) -> Option<String> {
        let mut data = [0u16; 512];
        let mut bytes = std::mem::size_of_val(&data) as u32;
        // SAFETY: both names end with a zero and `data` has `bytes` bytes.
        let r = unsafe { RegGetValueW(HKEY_LOCAL_MACHINE, wide(path).as_ptr(), wide(value).as_ptr(), RRF_RT_REG_SZ, std::ptr::null_mut(), data.as_mut_ptr().cast(), &mut bytes) };
        (r == ERROR_SUCCESS).then(|| String::from_utf16_lossy(&data[..(bytes as usize / 2).min(data.len())]).trim_end_matches('\0').to_string())
    }
}

#[cfg(unix)]
fn may_open(device: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let Ok(c) = std::ffi::CString::new(device.as_os_str().as_bytes()) else { return false };
    // SAFETY: `c` ends with a zero; nothing is opened.
    unsafe { libc::access(c.as_ptr(), libc::R_OK | libc::W_OK) == 0 }
}

/// The name of the group of `device` (`dialout`, `uucp`).
#[cfg(unix)]
fn group_of(device: &Path) -> Option<String> {
    use std::os::unix::fs::MetadataExt;
    let gid = std::fs::metadata(device).ok()?.gid();
    let groups = std::fs::read_to_string("/etc/group").ok()?;
    let name = groups.lines().find_map(|l| {
        let mut f = l.split(':');
        let name = f.next()?;
        (f.nth(1)?.parse() == Ok(gid)).then(|| name.to_string())
    });
    // Without a name: the group of a network directory. `root` helps nobody: nobody is added to it.
    name.filter(|n| n != "root")
}

// ---------------------------------------------------------------------------------------------------------------
// Opening

/// Why a port could not be opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpenError {
    /// There is no such port now.
    Missing { port: String },
    /// The name leads to something that is no serial port.
    NotSerial { port: String },
    /// The account of the core may not open it.
    Denied { port: String, group: Option<String> },
    /// Another program has it open; its name when the system tells it.
    Busy { port: String, by: Option<String> },
    /// The port does not take the settings.
    Settings { port: String, line: String },
    Failed { port: String, reason: String },
}

impl OpenError {
    /// The code of the window and of the tool's error.
    pub fn code(&self) -> &'static str {
        match self {
            OpenError::Missing { .. } => "serial_port_missing",
            OpenError::NotSerial { .. } => "serial_not_a_port",
            OpenError::Denied { .. } => "serial_port_denied",
            OpenError::Busy { .. } => "serial_port_busy",
            OpenError::Settings { .. } => "serial_settings_refused",
            OpenError::Failed { .. } => "serial_open_failed",
        }
    }

    /// What happened and what the person does about it (English: agents, records).
    pub fn advice(&self) -> String {
        match self {
            OpenError::Missing { port } => format!("There is no serial port {port} on the core's computer now. The adapter may be unplugged, or have another name: look at the list of ports."),
            OpenError::NotSerial { port } => format!("{port} is not a serial port of the core's computer. Take a name from the list of ports."),
            OpenError::Denied { port, group } => {
                let how = match group {
                    Some(g) => format!("it belongs to the group '{g}'. The person adds the account to that group (as an administrator: usermod -aG {g} <account>) and signs in to the computer again, then starts PartnerIT's core anew"),
                    None => "the person has to give the account the right to read and write it, or use another account".to_string(),
                };
                format!("The account of the core may not open {port}: {how}. PartnerIT does not change rights.")
            }
            OpenError::Busy { port, by } => {
                let who = by.as_ref().map_or_else(|| "another program".to_string(), |b| format!("the program {b}"));
                format!("{port} is in use by {who}. Two programs cannot share a serial port: the person closes the other one (a terminal such as minicom, screen or PuTTY, or a service such as ModemManager) and connects again.")
            }
            OpenError::Settings { port, line } => format!("{port} does not take the settings {line}. Ask the person for the settings of the device's console; the adapter may not support this speed."),
            OpenError::Failed { port, reason } => format!("{port} could not be opened: {reason}."),
        }
    }
}

/// An open port.
pub struct Port {
    pub(crate) port: SerialPort,
    /// Keeps other programs out as long as it is open.
    #[cfg(unix)]
    pub(crate) alone: std::fs::File,
    /// The name that stays the same.
    pub name: String,
    pub device: String,
    pub line: Line,
}

/// Opens `name` (a name of the list, a device, or a link to one) for this program alone.
pub fn open(name: &str, line: Line) -> Result<Port, OpenError> {
    let (known, device) = find(name, &list())?;
    open_device(&known, &device, line)
}

/// The port `name` means, when it is there now. Opens nothing.
pub fn present(name: &str) -> Option<PortInfo> {
    let list = list();
    let (_, device) = find(name, &list).ok()?;
    list.into_iter().find(|p| Path::new(&p.device) == device)
}

/// The port of `list` that `name` means: its stable name and its device.
fn find(name: &str, list: &[PortInfo]) -> Result<(String, PathBuf), OpenError> {
    let by_name = |n: &str| list.iter().find(|p| p.port == n || p.device == n || (cfg!(windows) && p.device.eq_ignore_ascii_case(n)));
    if let Some(p) = by_name(name) {
        return Ok((p.port.clone(), PathBuf::from(&p.device)));
    }
    let port = partnerit_desktop_tools::shown(name);
    // A name an administrator gave with a udev rule (`/dev/core-switch`) leads to a device of the list.
    let real = if name.starts_with("/dev/") { std::fs::canonicalize(name) } else { return Err(OpenError::Missing { port }) };
    match real {
        Ok(r) => match by_name(&r.to_string_lossy()) {
            Some(p) => Ok((name.to_string(), PathBuf::from(&p.device))),
            None => Err(OpenError::NotSerial { port }),
        },
        Err(_) => Err(OpenError::Missing { port }),
    }
}

/// Opens a device without looking at the list (the tests' pseudo-terminals are in no list).
pub(crate) fn open_device(name: &str, device: &Path, line: Line) -> Result<Port, OpenError> {
    let port = name.to_string();
    #[cfg(target_os = "linux")]
    if let Some(by) = lock_file_owner(device, Path::new("/var/lock")) {
        return Err(OpenError::Busy { port, by: Some(by) });
    }
    #[cfg(unix)]
    let alone = take_alone(device).map_err(|e| why_not(&port, device, line, false, &e))?;
    let settled = std::cell::Cell::new(false);
    let opened = SerialPort::open(device, |s: Settings| {
        settled.set(true);
        line.apply(s)
    });
    let p = opened.map_err(|e| why_not(&port, device, line, settled.get(), &e))?;
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        // The rest of the exclusion: from here on nobody else opens the port. After both openings, because it would
        // refuse the second of them too.
        // SAFETY: `alone` is open and the request takes no argument.
        unsafe { libc::ioctl(alone.as_raw_fd(), libc::TIOCEXCL as _) };
    }
    // A pseudo-terminal of the tests has no such lines; a port without them works all the same.
    if line.flow != LineFlow::RtsCts {
        let _ = p.set_rts(line.ready_lines);
    }
    let _ = p.set_dtr(line.ready_lines);
    Ok(Port {
        port: p,
        #[cfg(unix)]
        alone,
        name: port,
        device: device.to_string_lossy().into_owned(),
        line,
    })
}

#[cfg(unix)]
impl Drop for Port {
    /// The exclusion belongs to the device, not to this opening: another program that kept the port open would keep it too.
    /// The lock belongs to the opening, which a program the core is starting at this moment shares until it runs, so it is
    /// given back here and not left to the closing.
    fn drop(&mut self) {
        use std::os::fd::AsRawFd;
        // SAFETY: `alone` is open and neither call takes a pointer.
        unsafe {
            libc::ioctl(self.alone.as_raw_fd(), libc::TIOCNXCL as _);
            libc::flock(self.alone.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

fn why_not(port: &str, device: &Path, line: Line, settled: bool, e: &std::io::Error) -> OpenError {
    use std::io::ErrorKind;
    let port = port.to_string();
    #[cfg(unix)]
    let (busy, not_tty) = (matches!(e.raw_os_error(), Some(libc::EBUSY | libc::EWOULDBLOCK)), e.raw_os_error() == Some(libc::ENOTTY));
    // Windows answers "access denied" for a port that another program has open; a port has no rights of its own there.
    #[cfg(not(unix))]
    let (busy, not_tty) = (e.kind() == ErrorKind::PermissionDenied, false);
    if busy {
        OpenError::Busy { port, by: None }
    } else if not_tty {
        OpenError::NotSerial { port }
    } else if settled {
        OpenError::Settings { port, line: line.to_string() }
    } else if e.kind() == ErrorKind::PermissionDenied {
        #[cfg(unix)]
        let group = group_of(device);
        #[cfg(not(unix))]
        let group = None;
        let _ = device;
        OpenError::Denied { port, group }
    } else if e.kind() == ErrorKind::NotFound {
        OpenError::Missing { port }
    } else {
        OpenError::Failed { port, reason: e.to_string() }
    }
}

/// Opens the device a first time and takes its `flock`, which picocom, minicom and tio ask for (`TIOCEXCL`, which keeps out
/// the rest, does not stop root). The library's own opening shows no file descriptor to do this with.
#[cfg(unix)]
fn take_alone(device: &Path) -> std::io::Result<std::fs::File> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;
    let f = std::fs::OpenOptions::new().read(true).write(true).custom_flags(libc::O_NOCTTY | libc::O_NONBLOCK | libc::O_CLOEXEC).open(device)?;
    // SAFETY: `f` is open.
    if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(f)
}

/// The program that says in a lock file (`LCK..ttyUSB0`, the convention of minicom and uucp) that it uses the device.
#[cfg(target_os = "linux")]
fn lock_file_owner(device: &Path, dir: &Path) -> Option<String> {
    let name = device.file_name()?.to_str()?;
    let pid: u32 = std::fs::read_to_string(dir.join(format!("LCK..{name}"))).ok()?.split_whitespace().next()?.parse().ok()?;
    // A file whose program has ended says nothing.
    let comm = std::fs::read_to_string(format!("/proc/{pid}/comm")).ok()?;
    said(&comm)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn line_settings_are_checked_and_have_one_written_form() {
        assert_eq!(LineRequest::default().line().unwrap(), Line::default());
        assert_eq!(Line::default().to_string(), "9600 8N1");
        let r = LineRequest { baud: Some(115_200), data_bits: Some(7), parity: Some("even".into()), stop_bits: Some(2), flow: Some("rtscts".into()), ready_lines: Some(false) };
        let l = r.line().unwrap();
        assert_eq!(l.to_string(), "115200 7E2 rtscts");
        assert_eq!(Line::parse(&l.to_string()), Some(Line { ready_lines: true, ..l }));
        assert_eq!(Line::parse("250000"), Some(Line { baud: 250_000, ..Line::default() }), "any speed, not only the common ones");
        for bad in ["", "fast", "9600 9N1", "9600 8X1", "9600 8N1 dsr", "9600 8N1 none x", "0 8N1"] {
            assert_eq!(Line::parse(bad), None, "{bad}");
        }
        assert!(LineRequest { baud: Some(7), ..Default::default() }.line().unwrap_err().contains("`baud` is 7"));
        assert!(LineRequest { parity: Some("mark".into()), ..Default::default() }.line().unwrap_err().contains("none, odd, even"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_list_has_the_usb_details_and_the_name_that_stays() {
        use std::fs;
        use std::os::unix::fs::symlink;
        let d = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(d.path()).unwrap();
        let usb = root.join("sys/devices/usb1/1-2");
        fs::create_dir_all(usb.join("1-2:1.0/ttyUSB0")).unwrap();
        for (f, v) in [("idVendor", "0403\n"), ("idProduct", "6001\n"), ("manufacturer", "FTDI\n"), ("product", "FT232R\u{7} USB UART\n"), ("serial", "FAKE0001\n")] {
            fs::write(usb.join(f), v).unwrap();
        }
        let class = root.join("sys/class/tty");
        for (name, device, kind) in [("ttyUSB0", Some("sys/devices/usb1/1-2/1-2:1.0/ttyUSB0"), None), ("ttyS0", Some("sys/devices/pnp"), Some("4")), ("ttyS1", Some("sys/devices/pnp"), Some("0")), ("tty1", None, None), ("ttyUSB9", Some("sys/devices/pnp"), None)] {
            fs::create_dir_all(class.join(name)).unwrap();
            if let Some(to) = device {
                fs::create_dir_all(root.join(to)).unwrap();
                symlink(root.join(to), class.join(name).join("device")).unwrap();
            }
            if let Some(k) = kind {
                fs::write(class.join(name).join("type"), k).unwrap();
            }
        }
        fs::create_dir_all(root.join("dev/serial/by-id")).unwrap();
        // `ttyUSB9` has no device file: the adapter is just going away.
        for f in ["ttyUSB0", "ttyS0", "ttyS1", "tty1"] {
            fs::write(root.join("dev").join(f), "").unwrap();
        }
        symlink("../../ttyUSB0", root.join("dev/serial/by-id/usb-FTDI_FAKE0001-if00-port0")).unwrap();
        let l = list_under(&root);
        assert_eq!(l.iter().map(|p| p.port.as_str()).collect::<Vec<_>>(), ["/dev/serial/by-id/usb-FTDI_FAKE0001-if00-port0", "/dev/ttyS0"]);
        assert_eq!(l[0].device, "/dev/ttyUSB0");
        assert_eq!(l[0].usb, Some(UsbInfo { vendor_id: "0403".into(), product_id: "6001".into(), vendor: Some("FTDI".into()), product: Some("FT232R USB UART".into()), serial: Some("FAKE0001".into()) }));
        assert_eq!(l[1].usb, None);

        // By the name that stays, and by the device it leads to now.
        for n in ["/dev/serial/by-id/usb-FTDI_FAKE0001-if00-port0", "/dev/ttyUSB0"] {
            assert_eq!(find(n, &l).unwrap(), ("/dev/serial/by-id/usb-FTDI_FAKE0001-if00-port0".into(), PathBuf::from("/dev/ttyUSB0")));
        }
        assert_eq!(find("/dev/null", &l).unwrap_err().code(), "serial_not_a_port");
        assert_eq!(find("/dev/no-such-port", &l).unwrap_err().code(), "serial_port_missing");
        assert_eq!(find("/etc/hostname", &l).unwrap_err().code(), "serial_port_missing", "only names under /dev are looked at");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_lock_file_names_the_program_while_it_runs() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("LCK..ttyUSB0"), format!("{:>10}\n", std::process::id())).unwrap();
        std::fs::write(d.path().join("LCK..ttyUSB1"), "4194999\n").unwrap();
        assert!(lock_file_owner(Path::new("/dev/ttyUSB0"), d.path()).is_some());
        assert_eq!(lock_file_owner(Path::new("/dev/ttyUSB1"), d.path()), None, "its program has ended");
        assert_eq!(lock_file_owner(Path::new("/dev/ttyUSB2"), d.path()), None);
    }

    #[test]
    fn a_refusal_says_what_the_person_does() {
        let denied = OpenError::Denied { port: "/dev/ttyUSB0".into(), group: Some("dialout".into()) }.advice();
        assert!(denied.contains("group 'dialout'") && denied.contains("usermod -aG dialout") && denied.contains("does not change rights"), "{denied}");
        let busy = OpenError::Busy { port: "COM3".into(), by: None }.advice();
        assert!(busy.contains("another program") && busy.contains("closes the other one"), "{busy}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_port_is_opened_for_one_program() {
        let (_device, slave) = crate::testing::pair();
        let first = open_device("first", &slave, Line::default()).unwrap();
        let second = open_device("second", &slave, Line::default()).err().expect("the port is taken");
        assert_eq!(second.code(), "serial_port_busy");
        // A program that is being started has a copy of the opening until it runs.
        #[cfg(unix)]
        let _copy = first.alone.try_clone().unwrap();
        drop(first);
        open_device("again", &slave, Line { baud: 115_200, ..Line::default() }).unwrap();
        assert_eq!(open_device("no", Path::new("/dev/null"), Line::default()).err().unwrap().code(), "serial_not_a_port");
    }

    /// The computer's real ports: the test machine has none, or `COM1` of its virtual hardware.
    #[cfg(windows)]
    #[tokio::test]
    async fn a_com_port_is_opened_for_one_program_and_a_missing_one_is_refused() {
        let ports = list();
        println!("ports: {ports:?}");
        assert!(ports.iter().all(|p| p.port == p.device && p.port.starts_with("COM") && p.allowed));
        assert_eq!(open("COM251", Line::default()).err().expect("no such port").code(), "serial_port_missing");
        // The adapter that was pulled out after the list was read.
        assert_eq!(open_device("COM251", Path::new("COM251"), Line::default()).err().expect("no such port").code(), "serial_port_missing");
        for p in ports {
            // Another program of this computer may have it.
            let first = match open(&p.port.to_ascii_lowercase(), Line::default()) {
                Ok(f) => f,
                Err(e) => {
                    println!("{} is refused: {}", p.port, e.advice());
                    continue;
                }
            };
            assert_eq!(first.name, p.port);
            assert_eq!(open(&p.port, Line::default()).err().expect("the port is taken").code(), "serial_port_busy");
            drop(first);
            // Windows closes the handle once the runtime has seen the end of the reading that was under way.
            let closed = std::time::Instant::now();
            let again = loop {
                match open(&p.port, Line { baud: 115_200, ..Line::default() }) {
                    Ok(o) => break o,
                    Err(e) => assert!(e.code() == "serial_port_busy" && closed.elapsed() < std::time::Duration::from_secs(1), "{}", e.advice()),
                }
                tokio::task::yield_now().await;
            };
            println!("{} opened, refused to a second program, and opened again after {:?}", again.name, closed.elapsed());
        }
    }
}
