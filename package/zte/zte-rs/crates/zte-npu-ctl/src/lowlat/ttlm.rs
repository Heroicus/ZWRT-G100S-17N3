//! AP MLD ctrl_iface. Only a peer event or a live sample deadline wakes lowlat.
use super::*;
use std::collections::VecDeque;
use std::os::fd::AsRawFd;
use std::os::unix::{fs::MetadataExt, net::UnixDatagram};

const CTRL: &str = "/var/run/hostapd/zte-mld0";
const WINDOW: u64 = 25_000;
const PENDING_TIMEOUT: u64 = 3_500;

pub(super) fn config(text: &str) -> (bool, bool) {
    let uci = zte_sys::uci::UciPackage::parse(text);
    let Some(sec) = uci.section_by_name("zte_wifi7_mlo") else { return (false, false) };
    let mlo = sec.stype == "wifi-iface" && sec.get("mlo") == Some("1") && sec.get("disabled") != Some("1");
    (mlo, mlo && sec.get("smart_5g_ttlm") != Some("0"))
}

#[derive(Clone, Copy, Default)]
struct Sample {
    generation: u32,
    link: u8,
    state: u8,
    rssi: i16,
    age: u32,
    tx: u32,
    retries: u32,
    failed: u32,
    rate: u32,
}

impl Sample {
    fn parse(row: &str) -> Option<(&str, Self)> {
        let mut fields = row.split_ascii_whitespace();
        let mac = fields.next()?;
        let mut num = || fields.next()?.parse::<i64>().ok();
        let s = Self {
            generation: num()?.try_into().ok()?,
            link: num()?.try_into().ok()?,
            state: num()?.try_into().ok()?,
            rssi: num()?.try_into().ok()?,
            age: num()?.try_into().ok()?,
            tx: num()?.try_into().ok()?,
            retries: num()?.try_into().ok()?,
            failed: num()?.try_into().ok()?,
            rate: num()?.try_into().ok()?,
        };
        (mac.len() == 17 && s.link < 15 && s.state <= 3).then_some((mac, s))
    }
}

#[derive(Default)]
struct Peer {
    last: Sample,
    seen: u64,
    window: VecDeque<(u64, i16)>,
    until: u64,
    requested: Option<u64>,
    bad: u8,
    peak: u32,
    unsupported: bool,
}

#[derive(Debug, PartialEq)]
enum Action {
    Request,
    Teardown,
}

impl Peer {
    fn step(&mut self, now: u64, s: Sample) -> Option<Action> {
        if s.generation != self.last.generation || s.link != self.last.link {
            *self = Self { last: s, seen: now, ..Self::default() };
        }
        let prev = std::mem::replace(&mut self.last, s);
        let gap = now.saturating_sub(std::mem::replace(&mut self.seen, now));
        let tx = s.tx.saturating_sub(prev.tx) as u64;
        let retries = s.retries.saturating_sub(prev.retries) as u64;
        let lost = s.failed.saturating_sub(prev.failed) as u64;
        let stale = !(-110..0).contains(&s.rssi) || s.age > 2000;
        let unhealthy = s.rate == 0
            || s.rate < self.peak / 3
            || s.tx < prev.tx
            || s.retries < prev.retries
            || s.failed < prev.failed
            || (lost > 0 && lost * 20 >= tx)
            || (retries >= 3 && retries * 4 >= tx);
        // AP states: idle, awaiting response, peer + WM confirmed, blocked.
        self.unsupported |= s.state == 3;
        if s.state == 2 || s.state == 3 {
            self.requested = None;
        }
        if let Some(at) = self.requested {
            if s.state == 0 || now - at >= PENDING_TIMEOUT {
                self.unsupported = true;
            }
        }
        if s.state == 1 {
            if self.unsupported {
                self.until = now + 30_000;
                self.requested = None;
                self.bad = 0;
                self.peak = 0;
                return Some(Action::Teardown);
            }
            return None;
        }
        if s.state == 2 {
            self.bad = if unhealthy { self.bad.saturating_add(1) } else { 0 };
            if stale || s.rssi < -70 || self.bad >= 2 || self.unsupported {
                self.until = now + 30_000;
                self.requested = None;
                self.bad = 0;
                self.peak = 0;
                return Some(Action::Teardown);
            }
            self.peak = self.peak.max(s.rate);
            return None;
        }
        if prev.state == 2 && now >= self.until {
            self.until = now + 30_000;
        }
        if gap > 1500 || stale || unhealthy || s.rssi < -60 || self.unsupported || now < self.until {
            self.window.clear();
            self.peak = 0;
            return None;
        }
        self.peak = self.peak.max(s.rate);
        self.window.push_back((now, s.rssi));
        while self.window.get(1).is_some_and(|x| now - x.0 >= WINDOW) {
            self.window.pop_front();
        }
        let (lo, hi) = self.window.iter().fold((s.rssi, s.rssi), |(a, b), &(_, r)| (a.min(r), b.max(r)));
        if now - self.window[0].0 >= WINDOW && hi - lo <= 6 && s.age <= 250 {
            self.window.clear();
            self.requested = Some(now);
            return Some(Action::Request);
        }
        None
    }
}

#[derive(Default)]
pub(super) struct Controller {
    socket: Option<UnixDatagram>,
    inode: u64,
    next: Option<Instant>,
    peers: HashMap<String, Peer>,
    epoch: Option<Instant>,
}

fn exchange(sock: &UnixDatagram, cmd: &str) -> io::Result<String> {
    sock.send(cmd.as_bytes())?;
    let mut buf = [0; 4096];
    loop {
        let n = sock.recv(&mut buf)?;
        if !buf[..n].starts_with(b"<") {
            return Ok(String::from_utf8_lossy(&buf[..n]).into_owned());
        }
    }
}

#[cfg(target_os = "linux")]
fn connect() -> io::Result<UnixDatagram> {
    use std::os::{linux::net::SocketAddrExt, unix::net::SocketAddr};
    let addr = SocketAddr::from_abstract_name(format!("zte-lowlat-{}", std::process::id()))?;
    let sock = UnixDatagram::bind_addr(&addr)?;
    sock.connect(CTRL)?;
    sock.set_read_timeout(Some(Duration::from_millis(100)))?;
    sock.set_write_timeout(Some(Duration::from_millis(100)))?;
    if exchange(&sock, "ATTACH")?.trim() != "OK" {
        return Err(io::ErrorKind::NotConnected.into());
    }
    Ok(sock)
}

#[cfg(not(target_os = "linux"))]
fn connect() -> io::Result<UnixDatagram> {
    Err(io::ErrorKind::Unsupported.into())
}

impl Controller {
    pub(super) fn configure(&mut self, on: bool) {
        if !on {
            if let Some(sock) = self.socket.take() {
                for (mac, p) in &self.peers {
                    if p.requested.is_some() || matches!(p.last.state, 1 | 2) {
                        let _ = exchange(&sock, &format!("NEG_TTLM_TEARDOWN {mac} {}", p.last.generation));
                    }
                }
                let _ = exchange(&sock, "DETACH");
            }
            *self = Self::default();
            return;
        }
        let inode = fs::metadata(CTRL).map(|m| m.ino()).unwrap_or(0);
        if inode != self.inode || self.socket.is_none() {
            self.socket = None;
            if inode != 0 {
                self.socket = connect().ok();
            }
            self.inode = inode;
            self.next = self.socket.as_ref().map(|_| Instant::now());
            self.peers.clear();
        }
    }

    pub(super) fn fd(&self) -> Option<i32> {
        self.socket.as_ref().map(AsRawFd::as_raw_fd)
    }

    pub(super) fn timeout(&self, base: i32) -> i32 {
        self.next.map_or(base, |at| base.min(at.saturating_duration_since(Instant::now()).as_millis() as i32 + 1))
    }

    pub(super) fn tick(&mut self, event: bool) {
        let now = Instant::now();
        if !event && !self.next.is_some_and(|at| now >= at) {
            return;
        }
        if self.update(now).is_err() {
            // Never consume a late datagram as the next reply. The AP lease restores both links.
            self.socket = None;
            self.next = None;
        }
    }

    fn update(&mut self, now: Instant) -> io::Result<()> {
        let Some(sock) = &self.socket else {
            return Ok(());
        };
        let ms = now.duration_since(*self.epoch.get_or_insert(now)).as_millis() as u64;
        let rows = exchange(sock, "NEG_TTLM_POLL")?;
        let mut delay = None;
        for (mac, s) in rows.lines().filter_map(Sample::parse) {
            if !self.peers.contains_key(mac) {
                self.peers.insert(mac.to_owned(), Peer::default());
            }
            let p = self.peers.get_mut(mac).unwrap();
            let cmd = match p.step(ms, s) {
                Some(Action::Request) => Some(format!("NEG_TTLM {mac} {} {}", s.link, s.generation)),
                Some(Action::Teardown) => Some(format!("NEG_TTLM_TEARDOWN {mac} {}", s.generation)),
                None => None,
            };
            if let Some(cmd) = cmd {
                if exchange(sock, &cmd)?.trim() != "OK" {
                    p.unsupported = true;
                }
            }
            if !p.unsupported {
                let interval = if p.requested.is_some() || s.state != 0 { 200 } else { 1000 };
                delay = Some(interval.min(delay.unwrap_or(1000)));
            }
        }
        self.peers.retain(|_, p| p.seen == ms);
        self.next = delay.map(|d| now + Duration::from_millis(d));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(rssi: i16, state: u8) -> Sample {
        Sample { generation: 9, link: 3, rssi, rate: 1_200_000, state, ..Sample::default() }
    }

    fn lock() -> Peer {
        let mut p = Peer::default();
        for t in 0..25 {
            assert_eq!(p.step(t * 1000, sample(-60, 0)), None);
        }
        assert_eq!(p.step(25_000, sample(-54, 0)), Some(Action::Request));
        assert_eq!(p.step(25_200, sample(-61, 1)), None);
        assert!(p.requested.is_some());
        assert_eq!(p.step(25_400, sample(-61, 2)), None);
        assert!(p.requested.is_none());
        p
    }

    #[test]
    fn stable_then_hysteresis_and_cooldown() {
        let mut p = lock();
        assert_eq!(p.step(25_600, sample(-70, 2)), None);
        assert_eq!(p.step(25_800, sample(-71, 2)), Some(Action::Teardown));
        for t in 1..55 {
            assert_eq!(p.step(25_800 + t * 1000, sample(-55, 0)), None);
        }
        assert_eq!(p.step(80_800, sample(-55, 0)), Some(Action::Request));
    }

    #[test]
    fn jitter_gap_stale_and_retry_bursts_block_entry() {
        for mut bad in [sample(-61, 0), sample(-48, 0), sample(0, 0), sample(-57, 0), sample(-58, 0)] {
            if bad.rssi == -57 {
                bad.age = 3000;
            }
            if bad.rssi == -58 {
                bad.tx = 50;
                bad.retries = 20;
            }
            let mut p = Peer::default();
            for t in 0..38 {
                assert_eq!(p.step(t * 1000, if t == 14 { bad } else { sample(-55, 0) }), None);
            }
        }
        let mut p = Peer::default();
        for t in (0..15).chain(18..39) {
            assert_eq!(p.step(t * 1000, sample(-55, 0)), None);
        }
        // Entry requires fresh activity (age <= 250 ms), while active lock tolerates age <= 2000 ms.
        let mut p = Peer::default();
        for t in 0..25 {
            assert_eq!(p.step(t * 1000, sample(-55, 0)), None);
        }
        let mut idle = sample(-55, 0);
        idle.age = 400;
        assert_eq!(p.step(25_000, idle), None);
        let mut fresh = sample(-55, 0);
        fresh.age = 250;
        assert_eq!(p.step(26_000, fresh), Some(Action::Request));
        let mut active_idle = sample(-55, 2);
        active_idle.age = 1500;
        assert_eq!(p.step(26_200, active_idle), None);
        active_idle.age = 2001;
        assert_eq!(p.step(26_400, active_idle), Some(Action::Teardown));
    }

    #[test]
    fn rejection_and_timeout_are_per_association() {
        for state in [1, 3] {
            let mut p = Peer::default();
            for t in 0..=25 {
                p.step(t * 1000, sample(-50, 0));
            }
            assert!(p.requested.is_some());
            // Transient stale/bad/RSSI during PENDING must not abort with bogus Teardown.
            if state == 1 {
                assert_eq!(p.step(25_200, sample(0, 1)), None);
                assert_eq!(p.step(26_600, sample(-75, 1)), None);
                assert!(!p.unsupported);
            }
            assert_eq!(p.step(28_600, sample(-50, state)), (state == 1).then_some(Action::Teardown));
            assert!(p.unsupported);
            for t in 29..65 {
                assert_eq!(p.step(t * 1000, sample(-50, 0)), None);
            }
            let new = Sample { generation: 10, ..sample(-50, 0) };
            for t in 65..90 {
                assert_eq!(p.step(t * 1000, new), None);
            }
            assert_eq!(p.step(90_000, new), Some(Action::Request));
        }
    }

    #[test]
    fn consecutive_loss_or_rate_collapse_and_missing_rssi() {
        for loss in [true, false] {
            let mut p = lock();
            for i in 1..=2 {
                let mut s = sample(-55, 2);
                if loss {
                    s.tx = i * 20;
                    s.failed = i * 2;
                } else {
                    s.rate = 90_000;
                }
                assert_eq!(p.step(25_400 + i as u64 * 200, s), (i == 2).then_some(Action::Teardown));
            }
        }
        assert_eq!(lock().step(25_600, sample(0, 2)), Some(Action::Teardown));
    }

    #[test]
    fn empty_mld_keeps_existing_poll_and_scoped_uci() {
        let mut c = Controller::default();
        c.tick(false);
        assert_eq!(c.timeout(5000), 5000);
        assert!(c.fd().is_none() && c.peers.is_empty());
        let mlo = "config wifi-iface 'zte_wifi7_mlo'\n option mlo '1'\n";
        assert_eq!(config("config wifi-iface 'other'\n option mlo '1'"), (false, false));
        assert_eq!(config(mlo), (true, true));
        assert_eq!(config(&format!("{mlo} option smart_5g_ttlm '0'")), (true, false));
        assert_eq!(config(&format!("{mlo} config wifi-iface other\n option smart_5g_ttlm '0'")), (true, true));
        assert!(Sample::parse("02:00:00:00:00:01 9 15 0 -50 50 0 0 0 90000").is_none());
    }

    #[test]
    fn disable_releases_only_our_live_lease() {
        let (client, server) = UnixDatagram::pair().unwrap();
        let mut c = Controller { socket: Some(client), ..Controller::default() };
        c.peers.insert("02:00:00:00:00:01".into(), lock());
        c.peers.insert("02:00:00:00:00:02".into(), Peer::default());
        let worker = std::thread::spawn(move || {
            server.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            for expected in ["NEG_TTLM_TEARDOWN 02:00:00:00:00:01 9", "DETACH"] {
                let mut b = [0; 128];
                let n = server.recv(&mut b).unwrap();
                assert_eq!(&b[..n], expected.as_bytes());
                server.send(b"OK\n").unwrap();
            }
        });
        c.socket.as_ref().unwrap().set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        c.configure(false);
        worker.join().unwrap();
        assert!(c.fd().is_none() && c.next.is_none() && c.peers.is_empty());
    }

    #[test]
    fn socket_roundtrip_uses_dynamic_link_cookie_and_ack_before_teardown() {
        let (client, server) = UnixDatagram::pair().unwrap();
        let start = Instant::now();
        let mut c = Controller { socket: Some(client), ..Controller::default() };
        let mac = "02:00:00:00:00:01";
        let peer = std::thread::spawn(move || {
            server.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let expect = |cmd: &str| {
                let mut b = [0; 128];
                let n = server.recv(&mut b).unwrap();
                assert_eq!(&b[..n], cmd.as_bytes());
            };
            for t in 0..=29 {
                expect("NEG_TTLM_POLL");
                if t == 29 {
                    server.send(b"").unwrap();
                    break;
                }
                let (state, rssi) = match t {
                    26 => (1, -60),
                    27 => (2, -65),
                    28 => (2, -74),
                    _ => (0, -56),
                };
                server.send(format!("{mac} 22 3 {state} {rssi} 50 20 1 0 900000\n").as_bytes()).unwrap();
                if t == 25 || t == 28 {
                    expect(&if t == 25 {
                        format!("NEG_TTLM {mac} 3 22")
                    } else {
                        format!("NEG_TTLM_TEARDOWN {mac} 22")
                    });
                    server.send(b"OK\n").unwrap();
                }
            }
        });
        c.socket.as_ref().unwrap().set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        for t in 0..=29 {
            c.update(start + Duration::from_millis(if t <= 25 { t * 1000 } else { 25_000 + (t - 25) * 200 }))
                .unwrap();
        }
        peer.join().unwrap();
        assert!(c.peers.is_empty() && c.next.is_none());
    }
}
