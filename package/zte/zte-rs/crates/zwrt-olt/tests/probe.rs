// SPDX-License-Identifier: GPL-2.0-only
//! External simulation: compile the library without cfg(test).
#![cfg(feature = "sim")]
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use zwrt_olt::omci::OmccProbe;
use zwrt_olt::policy::AlarmKind;
use zwrt_olt::{
    bus::{InMemoryBus, LaserSafetyGuard, MockUx3326I2c},
    daemon::{OltEngine, PonLedController},
    hal::{OltError, OnuState, PonFamily, Result},
    mock_ont::{MockFiberBus, MockOltHal, MockOmciTransport, MockOnt},
    omci::{me_class, OmciMessage, OmciMsgType, OmciResult, OmciTransport},
    policy::{MemoryFttrSysfs, MonitoringPolicy, PolicyConfig},
    ux3326::*,
};
struct Led;
impl PonLedController for Led {
    fn is_muted(&self) -> bool {
        true
    }
    fn set_brightness(&self, _: bool) -> Result<()> {
        Ok(())
    }
}
const BUSY: u64 = 1;
const LOCAL_ERROR: u64 = 2;
const SILENT: u64 = 3;
const FULL_TIMEOUT: u64 = 4;

#[derive(Default)]
struct Ctrl {
    mode: AtomicU64,
    calls: AtomicU64,
}
struct Wire {
    ctrl: Arc<Ctrl>,
    mock: MockOmciTransport,
}
impl OmciTransport for Wire {
    fn exchange(&self, family: PonFamily, id: u16, request: &[u8]) -> Result<Vec<u8>> {
        self.mock.exchange(family, id, request)
    }
    fn exchange_probes(
        &self,
        family: PonFamily,
        batch: &mut [OmccProbe],
        timeout: Duration,
    ) -> Result<()> {
        assert_eq!(timeout, Duration::from_millis(600));
        let mode = self.ctrl.mode.load(SeqCst);
        for p in batch {
            self.ctrl.calls.fetch_add(1, SeqCst);
            let req = OmciMessage::decode(&p.request, true)?;
            assert_eq!(req.me_class, me_class::ONU_G);
            assert_eq!(req.msg_type, OmciMsgType::Get);
            assert_eq!(req.me_instance, 0);
            let code = match mode {
                BUSY => OmciResult::DeviceBusy,
                LOCAL_ERROR => return Err(OltError::Io("simulated link error".into())),
                SILENT | FULL_TIMEOUT => continue,
                _ => {
                    p.reply = Some(self.mock.exchange(family, p.onu_id, &p.request)?);
                    continue;
                }
            };
            p.reply = Some(
                OmciMessage::new_response(
                    req.tci,
                    req.msg_type,
                    req.format,
                    req.me_class,
                    req.me_instance,
                    vec![code as u8],
                )
                .encode()?,
            );
        }
        if mode == FULL_TIMEOUT {
            std::thread::sleep(timeout);
        }
        Ok(())
    }
}
fn make_mock_v2_cal() -> Ux3326Calibration {
    let mut lower_a2 = [0x19u8; UX3326S_LEN_LOWER_A2];
    lower_a2[UX3326S_REG_CALIB_COEFF_START as usize] = 0x5a;
    lower_a2[UX3326S_REG_CALIB_COEFF_START as usize + 39] = 0xa5;
    let mut page80 = [0x24u8; UX3326S_LEN_PAGE80];
    page80[0x10] = 0x40;
    let p81 = [0x155u16; UX3326S_CNT_PAGE81];
    let p82 = [0x2aau16; UX3326S_CNT_PAGE82];
    let p83 = [0x099u16; UX3326S_CNT_PAGE83];
    let p84 = [0x301u16; UX3326S_CNT_PAGE84];
    let p85 = [0x15u8; UX3326S_CNT_PAGE85];
    let blob = Ux3326Calibration::build_5744_blob(&lower_a2, &page80, &p81, &p82, &p83, &p84, &p85);
    Ux3326Calibration::parse_5744(&blob).unwrap()
}
fn rig() -> (OltEngine, Arc<Ctrl>, Arc<Mutex<MockFiberBus>>) {
    let bus = MockFiberBus::new(PonFamily::Gpon, vec![MockOnt::huawei_hwtc()]);
    let ctrl = Arc::new(Ctrl::default());
    let wire = Wire {
        ctrl: ctrl.clone(),
        mock: MockOmciTransport::new(bus.clone()),
    };
    let policy = MonitoringPolicy::new(
        PolicyConfig::transparent(),
        Box::new(MemoryFttrSysfs::new()),
    );
    let spi = Arc::new(InMemoryBus::new_zx279201());
    let i2c = Arc::new(MockUx3326I2c::with_gpio6_bus(spi.clone()));
    i2c.seed_ddm_6d([0x28, 0x80, 0x80, 0xe8, 0x18, 0x6a, 0x4e, 0x20, 0x00, 0x64]);
    let guard = LaserSafetyGuard::arm(spi.clone(), 0, None, None).unwrap();
    let xcvr = Ux3326Transceiver::new(i2c, Some(make_mock_v2_cal())).with_sleep_enabled(false);
    spi.set_laser_allowed(true);
    let mut e = OltEngine::new(
        0,
        Box::new(MockOltHal::new(bus.clone())),
        Box::new(wire),
        policy,
    )
    .with_ux3326(xcvr, Some(spi))
    .with_safety_guard(guard)
    .with_led_controller(Box::new(Led));
    e.start(true).unwrap();
    e.trigger_discovery().unwrap();
    e.tick(1).unwrap();
    assert_eq!(e.onu(1).unwrap().state, OnuState::OmciProvisioned);
    assert_eq!(ctrl.calls.load(SeqCst), 0, "queue drain must not probe");
    (e, ctrl, bus)
}

fn next_cycle() {
    std::thread::sleep(Duration::from_millis(2020));
}

#[test]
fn busy_and_local_error_do_not_prove_loss() {
    for fault in [BUSY, LOCAL_ERROR] {
        let (mut e, c, b) = rig();
        let alloc = e.onu(1).unwrap().plan.alloc_id;
        c.mode.store(fault, SeqCst);
        for n in [3, 5] {
            if n == 5 {
                next_cycle();
            }
            let outcome = e.ranging_step(n);
            if fault == LOCAL_ERROR {
                assert!(matches!(outcome, Err(OltError::Io(_))));
            } else {
                assert!(outcome.unwrap().0.offline_cleaned.is_empty());
            }
        }
        let live = b.lock().unwrap().alloc_bindings.contains_key(&alloc);
        assert_eq!(c.calls.load(SeqCst), 2);
        assert_eq!(e.onu(1).unwrap().state, OnuState::OmciProvisioned);
        assert!(live);
        println!("fault={fault} probes=2 state=OmciProvisioned grant_kept={live}");
    }
}

#[test]
fn one_round_cannot_count_two_misses() {
    let (mut e, c, _) = rig();
    for n in 1..15 {
        e.ranging_step(n * 2).unwrap();
    }
    next_cycle();
    c.calls.store(0, SeqCst);
    c.mode.store(SILENT, SeqCst);
    // Avoid the scheduled optical sample, which independently proves liveness.
    e.set_optical_poll_interval(600);
    let result = e.ranging_step(30).unwrap().0;
    assert_eq!(c.calls.load(SeqCst), 1);
    assert!(result.offline_cleaned.is_empty());
    assert_eq!(e.onu(1).unwrap().omci_fail_count, 1);
    assert_eq!(e.onu(1).unwrap().state, OnuState::OmciProvisioned);
    println!("step=15 probes=1 state=OmciProvisioned cleaned=[]");
}

#[test]
fn single_timeout_then_success() {
    let (mut e, c, _) = rig();
    c.mode.store(SILENT, SeqCst);
    e.ranging_step(3).unwrap();
    assert_eq!(e.onu(1).unwrap().omci_fail_count, 1);
    c.mode.store(0, SeqCst);
    next_cycle();
    e.ranging_step(5).unwrap();
    assert_eq!(e.onu(1).unwrap().omci_fail_count, 0);
    assert_eq!(e.onu(1).unwrap().state, OnuState::OmciProvisioned);
    assert_eq!(c.calls.load(SeqCst), 2);
}

#[test]
fn rejoin_starts_a_fresh_session() {
    let (mut e, c, b) = rig();
    let serial = b.lock().unwrap().onts[0].serial;
    c.mode.store(SILENT, SeqCst);
    e.ranging_step(3).unwrap();
    assert_eq!(e.onu(1).unwrap().omci_fail_count, 1);
    b.lock().unwrap().reset_ont_for_rejoin(&serial);
    e.trigger_discovery().unwrap();
    let summary = e.tick(5).unwrap();
    assert_eq!(summary.newly_provisioned, vec![1]);
    assert!(summary.offline_cleaned.is_empty());
    assert_eq!(e.onu(1).unwrap().omci_fail_count, 0);
    next_cycle();
    assert!(e.ranging_step(7).unwrap().0.offline_cleaned.is_empty());
    assert_eq!(e.onu(1).unwrap().omci_fail_count, 1);
    assert_eq!(e.onu(1).unwrap().state, OnuState::OmciProvisioned);
    println!("rejoin: first miss state=OmciProvisioned cleaned=[]");
}

#[test]
fn three_silent_omcc_endpoints() {
    let (mut e, c, b) = rig();
    b.lock()
        .unwrap()
        .onts
        .extend([MockOnt::zte_zteg(), MockOnt::fiberhome_fhtt()]);
    e.trigger_discovery().unwrap();
    e.tick(2).unwrap();
    assert_eq!(e.online_onu_count(), 3);
    c.mode.store(FULL_TIMEOUT, SeqCst);
    c.calls.store(0, SeqCst);
    let start = Instant::now();
    let (s, wait) = e.ranging_step(4).unwrap();
    let elapsed = start.elapsed();
    assert_eq!(c.calls.load(SeqCst), 3);
    assert!(s.offline_cleaned.is_empty());
    assert!(elapsed < Duration::from_millis(1500));
    assert_eq!(e.online_onu_count(), 3);
    std::thread::sleep(Duration::from_millis(wait + 20));
    let s = e.ranging_step(6).unwrap().0;
    assert_eq!(s.offline_cleaned, vec![1, 2, 3]);
    assert_eq!(s.alarms_raised.len(), 3);
    assert!(s
        .alarms_raised
        .iter()
        .all(|a| a.kind == AlarmKind::OmccTimeout));
    assert_eq!(e.online_onu_count(), 0);
    println!(
        "3 endpoints: first_round_ms={} offline_ms={} alarms=omcc_timeout",
        elapsed.as_millis(),
        start.elapsed().as_millis()
    );
}
