// SPDX-License-Identifier: GPL-2.0-only
//! Probe scheduling, transport bounds and hardware indications are separate contracts.
use super::*;
use crate::mock_ont::{tests::make_engine, MockFiberBus, MockOmciTransport, MockOnt};
use crate::omci::{
    encode_miniolt_rx_frame, me_class, OmccProbe, OmciMessage, OmciMsgType, OmciResult,
};
use crate::policy::{AlarmKind, FttrSysfsBackend};
use std::sync::Mutex;

type Fiber = Arc<Mutex<MockFiberBus>>;

fn online(family: PonFamily, onts: Vec<MockOnt>) -> (OltEngine, Fiber) {
    let (mut engine, bus, _) = make_engine(family, onts, PolicyConfig::transparent());
    engine.start(true).unwrap();
    engine.trigger_discovery().unwrap();
    engine.tick(1).unwrap();
    assert!(engine.online_onu_count() > 0);
    (engine, bus)
}

fn round(engine: &mut OltEngine, when: Instant) -> Result<TickSummary> {
    let mut summary = TickSummary::default();
    engine.probe_online_onus(when, &mut summary)?;
    Ok(summary)
}

fn reply(p: &OmccProbe, code: OmciResult) -> Vec<u8> {
    let req = OmciMessage::decode(&p.request, true).unwrap();
    assert_eq!(req.me_class, me_class::ONU_G);
    assert_eq!(req.me_instance, 0);
    assert_eq!(req.msg_type, OmciMsgType::Get);
    assert_eq!(&req.contents[..2], &[0x80, 0]);
    OmciMessage::new_response(
        req.tci,
        req.msg_type,
        req.format,
        req.me_class,
        0,
        vec![code as u8],
    )
    .encode()
    .unwrap()
}

struct Probes(fn(&mut [OmccProbe]) -> Result<()>);
impl OmciTransport for Probes {
    fn exchange(&self, _: PonFamily, _: u16, _: &[u8]) -> Result<Vec<u8>> {
        panic!("probe used the ordinary OMCI path")
    }
    fn exchange_probes(
        &self,
        _: PonFamily,
        probes: &mut [OmccProbe],
        timeout: Duration,
    ) -> Result<()> {
        assert_eq!(timeout, Duration::from_millis(600));
        (self.0)(probes)
    }
}

#[test]
fn matching_negative_ack_is_alive_and_shared_errors_propagate() {
    for family in [
        PonFamily::Gpon,
        PonFamily::GponSym,
        PonFamily::XgPon,
        PonFamily::XgsPon,
    ] {
        let (mut engine, bus) = online(family, vec![MockOnt::huawei_hwtc()]);
        let alloc = engine.onu(1).unwrap().plan.alloc_id;
        let start = Instant::now();
        engine.omci_transport = Box::new(Probes(|_| Ok(())));
        round(&mut engine, start).unwrap();
        assert_eq!(engine.onu(1).unwrap().omci_fail_count, 1);
        engine.omci_transport = Box::new(Probes(|p| {
            p[0].reply = Some(reply(&p[0], OmciResult::DeviceBusy));
            Ok(())
        }));
        engine.set_clock(5);
        for s in [2, 4] {
            round(&mut engine, start + Duration::from_secs(s)).unwrap();
        }
        assert_eq!(engine.onu(1).unwrap().omci_fail_count, 0);
        assert_eq!(engine.onu(1).unwrap().last_seen_secs, 5);
        engine.omci_transport = Box::new(Probes(|_| Err(OltError::Io("link down".into()))));
        for s in [6, 8] {
            assert!(matches!(
                round(&mut engine, start + Duration::from_secs(s)),
                Err(OltError::Io(_))
            ));
        }
        engine.omci_transport = Box::new(Probes(|_| Err(OltError::Bus("local".into()))));
        assert!(matches!(
            round(&mut engine, start + Duration::from_secs(10)),
            Err(OltError::Bus(_))
        ));
        assert_eq!(engine.onu(1).unwrap().state, OnuState::OmciProvisioned);
        assert!(bus.lock().unwrap().alloc_bindings.contains_key(&alloc));
    }
}

#[test]
fn once_per_steady_cycle_even_with_followup_ticks_and_clock_jumps() {
    let (mut e, _) = online(PonFamily::Gpon, vec![MockOnt::zte_zteg()]);
    e.poll_tick = 14;
    e.omci_transport = Box::new(Probes(|_| Ok(())));
    let first = e.ranging_step(3).unwrap().0;
    assert!(first.offline_cleaned.is_empty());
    assert_eq!(e.onu(1).unwrap().omci_fail_count, 1);
    let t = e.last_omcc_round.unwrap();
    e.tick(4).unwrap();
    e.tick(2).unwrap();
    e.set_clock(u64::MAX - 1);
    round(&mut e, t + Duration::from_millis(1999)).unwrap();
    assert_eq!(e.onu(1).unwrap().omci_fail_count, 1);
    e.set_clock(5);
    let second = round(&mut e, t + Duration::from_secs(2)).unwrap();
    assert_eq!(second.offline_cleaned, vec![1]);
    assert_eq!(second.alarms_raised[0].kind, AlarmKind::OmccTimeout);
    assert_eq!(e.onu(1).unwrap().state, OnuState::Offline);
}

#[test]
fn silent_peer_cleanup_is_scoped_and_rejoin_clears_alarm_and_counter() {
    let (mut e, b) = online(
        PonFamily::Gpon,
        vec![MockOnt::huawei_hwtc(), MockOnt::zte_zteg()],
    );
    let sn = e.onu(1).unwrap().serial.0;
    let keep = e.onu(2).unwrap().plan.alloc_id;
    let drop_alloc = e.onu(1).unwrap().plan.alloc_id;
    let start = Instant::now();
    fn healthy_second_peer(batch: &mut [OmccProbe]) -> Result<()> {
        for p in batch.iter_mut().filter(|p| p.onu_id == 2) {
            p.reply = Some(reply(p, OmciResult::NotSupported));
        }
        Ok(())
    }
    e.omci_transport = Box::new(Probes(healthy_second_peer));
    for n in 0..2 {
        let s = round(&mut e, start + Duration::from_secs(n * 2)).unwrap();
        assert_eq!(s.offline_cleaned.len(), n as usize);
    }
    assert_eq!(e.onu(1).unwrap().state, OnuState::Offline);
    assert_eq!(e.onu(2).unwrap().state, OnuState::OmciProvisioned);
    assert!(b.lock().unwrap().alloc_bindings.contains_key(&keep));
    assert!(!b.lock().unwrap().alloc_bindings.contains_key(&drop_alloc));
    assert!(e
        .policy()
        .active_alarms()
        .iter()
        .any(|a| a.kind == AlarmKind::OmccTimeout));
    assert!(e
        .policy()
        .active_alarms()
        .iter()
        .all(|a| a.kind != AlarmKind::LinkLos));
    b.lock().unwrap().reset_ont_for_rejoin(&sn);
    e.omci_transport = Box::new(MockOmciTransport::new(b.clone()));
    e.trigger_discovery().unwrap();
    assert_eq!(e.tick(6).unwrap().newly_provisioned, vec![1]);
    assert_eq!(e.onu(1).unwrap().omci_fail_count, 0);
    assert!(e
        .policy()
        .active_alarms()
        .iter()
        .all(|a| a.kind != AlarmKind::OmccTimeout));
    e.omci_transport = Box::new(Probes(healthy_second_peer));
    assert!(round(&mut e, start + Duration::from_secs(4))
        .unwrap()
        .offline_cleaned
        .is_empty());
    assert_eq!(e.onu(1).unwrap().omci_fail_count, 1);
    // The same serial may rejoin without a previous LOS.
    b.lock().unwrap().reset_ont_for_rejoin(&sn);
    e.omci_transport = Box::new(MockOmciTransport::new(b.clone()));
    e.trigger_discovery().unwrap();
    e.tick(8).unwrap();
    assert_eq!(e.onu(1).unwrap().omci_fail_count, 0);
    e.omci_transport = Box::new(Probes(healthy_second_peer));
    assert!(round(&mut e, start + Duration::from_secs(6))
        .unwrap()
        .offline_cleaned
        .is_empty());
    assert_eq!(e.onu(1).unwrap().state, OnuState::OmciProvisioned);
}

#[test]
fn pending_bridge_keeps_its_fifteen_second_retry_without_probes() {
    let (mut e, b) = online(
        PonFamily::Gpon,
        vec![MockOnt::huawei_hwtc(), MockOnt::zte_zteg()],
    );
    let healthy = e.onu(1).unwrap().plan.alloc_id;
    let silent = b.lock().unwrap().onts.pop().unwrap();
    e.apply_policy_config(PolicyConfig::transparent()).unwrap();
    assert_eq!(e.onu(2).unwrap().provision_retry_at, Some(16));
    let start = Instant::now();
    e.omci_transport = Box::new(Probes(|batch| {
        assert_eq!(batch.len(), 1);
        assert_eq!(batch[0].onu_id, 1);
        batch[0].reply = Some(reply(&batch[0], OmciResult::Success));
        Ok(())
    }));
    round(&mut e, start).unwrap();
    round(&mut e, start + Duration::from_secs(2)).unwrap();
    assert_eq!(e.onu(2).unwrap().omci_fail_count, 0);
    e.omci_transport = Box::new(MockOmciTransport::new(b.clone()));
    b.lock().unwrap().onts.push(silent);
    assert!(e.tick(5).unwrap().newly_provisioned.is_empty());
    assert_eq!(e.tick(16).unwrap().newly_provisioned, vec![2]);
    assert_eq!(e.onu(2).unwrap().state, OnuState::OmciProvisioned);
    assert!(b.lock().unwrap().alloc_bindings.contains_key(&healthy));
}

#[test]
fn epon_is_excluded_and_hardware_events_still_take_priority() {
    for family in [PonFamily::Epon1G, PonFamily::Epon10G] {
        let (mut e, _) = online(family, vec![MockOnt::zte_zteg()]);
        e.omci_transport = Box::new(Probes(|_| panic!("no probes on EPON")));
        round(&mut e, Instant::now()).unwrap();
        assert!(e.last_omcc_round.is_none());
    }
    let (mut e, b) = online(
        PonFamily::Gpon,
        vec![MockOnt::huawei_hwtc(), MockOnt::zte_zteg()],
    );
    e.omci_transport = Box::new(Probes(|_| panic!("offline peers cannot be probed")));
    b.lock().unwrap().inject_los(1);
    b.lock().unwrap().inject_dying_gasp(2);
    let s = e.ranging_step(2).unwrap().0;
    assert_eq!(s.offline_cleaned, vec![1, 2]);
    assert_eq!(e.onu(1).unwrap().state, OnuState::Los);
    assert_eq!(e.onu(2).unwrap().state, OnuState::DyingGasp);
}

#[test]
fn batch_size_is_bounded_and_rotates_past_low_ids() {
    let (mut e, _) = online(PonFamily::Gpon, vec![MockOnt::zte_zteg()]);
    for id in 2..=20 {
        let mut rec = e.onu(1).unwrap().clone();
        rec.onu_id = id;
        e.onus.insert(id, rec);
    }
    e.omci_transport = Box::new(Probes(|p| {
        assert_eq!(p.len(), 16);
        Ok(())
    }));
    let t = Instant::now();
    round(&mut e, t).unwrap();
    assert_eq!(e.omcc_cursor, 16);
    assert_eq!(e.onu(17).unwrap().omci_fail_count, 0);
    e.omci_transport = Box::new(Probes(|batch| {
        assert_eq!(batch[0].onu_id, 17);
        assert_eq!(batch[4].onu_id, 1);
        for p in batch {
            p.reply = Some(reply(p, OmciResult::Success));
        }
        Ok(())
    }));
    round(&mut e, t + Duration::from_secs(2)).unwrap();
    assert_eq!(e.omcc_cursor, 12);
    assert_eq!(e.onu(1).unwrap().omci_fail_count, 0);
    assert_eq!(e.onu(13).unwrap().omci_fail_count, 1);
}

#[test]
fn cleanup_error_propagates_without_changing_transport_defaults() {
    struct FailedGemSync;
    impl FttrSysfsBackend for FailedGemSync {
        fn set_client_isolate(&self, _: bool) -> Result<()> {
            Ok(())
        }
        fn get_client_isolate(&self) -> Result<bool> {
            Ok(false)
        }
        fn read_isolate_drops(&self) -> Result<u64> {
            Ok(0)
        }
        fn sync_gem_list(&self, _: &[u16]) -> Result<()> {
            Err(OltError::Io("mock gem sync".into()))
        }
    }
    let (mut e, _) = online(PonFamily::Gpon, vec![MockOnt::zte_zteg()]);
    e.policy = MonitoringPolicy::new(PolicyConfig::transparent(), Box::new(FailedGemSync));
    e.omci_transport = Box::new(Probes(|_| Ok(())));
    let t = Instant::now();
    round(&mut e, t).unwrap();
    assert!(matches!(
        round(&mut e, t + Duration::from_secs(2)),
        Err(OltError::Io(_))
    ));
    let linux = crate::LinuxOmciTransport::new("unused").with_timeout(Duration::from_millis(1500));
    linux
        .exchange_probes(PonFamily::Gpon, &mut [], OMCC_TIMEOUT)
        .unwrap();
    let _lock = linux.sock.lock().unwrap();
    let probe = OmccProbe {
        onu_id: 1,
        request: vec![0, 1],
        reply: None,
    };
    assert!(matches!(
        linux.exchange_probes(PonFamily::Gpon, &mut [probe], OMCC_TIMEOUT),
        Err(OltError::Protocol(_))
    ));
    assert_eq!(linux.timeout, Duration::from_millis(1500));
}

#[test]
fn one_receive_deadline_demultiplexes_out_of_order_and_rejects_noise() {
    let probe = |id: u16| OmccProbe {
        onu_id: id,
        request: id.to_be_bytes().to_vec(),
        reply: None,
    };
    let mut batch = [probe(1), probe(2)];
    let wire = |id: u16, tci: u8, flags: u8| {
        let mut payload = vec![0; 48];
        payload[1] = tci;
        payload[2] = flags;
        encode_miniolt_rx_frame(id, &payload).unwrap()
    };
    let mut frames = vec![
        wire(1, 1, 0x49),
        wire(2, 1, 0x29),
        wire(2, 2, 0x29),
        wire(2, 2, 0x29),
        wire(1, 1, 0x29),
    ]
    .into_iter();
    let deadline = Instant::now() + Duration::from_millis(200);
    crate::collect_probe_replies(
        &mut batch,
        deadline,
        |until, buf| {
            assert_eq!(until, deadline);
            let f = frames.next().unwrap();
            buf[..f.len()].copy_from_slice(&f);
            Ok(f.len())
        },
        || Ok(()),
    )
    .unwrap();
    assert!(frames.next().is_none());
    for p in batch {
        assert_eq!(p.reply.unwrap()[..2], p.request[..2]);
    }
    let mut noise = [probe(1)];
    let flood = crate::collect_probe_replies(
        &mut noise,
        Instant::now() + OMCC_TIMEOUT,
        |_, _| Ok(0),
        || Ok(()),
    );
    assert!(matches!(flood, Err(OltError::Protocol(_))));
    let local = crate::collect_probe_replies(
        &mut noise,
        Instant::now() + OMCC_TIMEOUT,
        |_, _| Err(OltError::Io("cancel".into())),
        || Ok(()),
    );
    assert!(matches!(local, Err(OltError::Io(_))));
}

#[test]
fn malformed_or_incomplete_round_is_not_a_timeout() {
    let (mut e, _) = online(PonFamily::Gpon, vec![MockOnt::zte_zteg()]);
    let t = Instant::now();
    e.omci_transport = Box::new(Probes(|_| Ok(())));
    round(&mut e, t).unwrap();
    assert_eq!(e.onu(1).unwrap().omci_fail_count, 1);
    e.omci_transport = Box::new(Probes(|p| {
        let mut raw = reply(&p[0], OmciResult::Success);
        raw[47] ^= 1;
        p[0].reply = Some(raw);
        Ok(())
    }));
    e.set_clock(4);
    round(&mut e, t + Duration::from_secs(2)).unwrap();
    assert_eq!(e.onu(1).unwrap().omci_fail_count, 0);
    assert_eq!(e.onu(1).unwrap().last_seen_secs, 1);
    e.omci_transport = Box::new(Probes(|_| {
        Err(OltError::Protocol("unrelated frame limit".into()))
    }));
    for n in [4, 6] {
        assert!(round(&mut e, t + Duration::from_secs(n))
            .unwrap()
            .offline_cleaned
            .is_empty());
    }
    assert_eq!(e.onu(1).unwrap().state, OnuState::OmciProvisioned);
}

#[test]
fn sixteen_silent_onus_share_one_window_with_bwmap_renewal() {
    let mut probes: Vec<_> = (1..=16)
        .map(|id| OmccProbe {
            onu_id: id,
            request: vec![0, id as u8],
            reply: None,
        })
        .collect();
    let mut renewals = 0;
    let mut waits = 0;
    let start = Instant::now();
    let deadline = start + OMCC_TIMEOUT;
    crate::collect_probe_replies(
        &mut probes,
        deadline,
        |until, _| {
            assert!(until <= deadline);
            waits += 1;
            thread::sleep(until.saturating_duration_since(Instant::now()));
            Err(OltError::Timeout("simulated silence".into()))
        },
        || {
            renewals += 1;
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(renewals, 1);
    assert_eq!(waits, 2);
    assert!(probes.iter().all(|p| p.reply.is_none()));
    println!(
        "16 ONUs: waits={waits} renewals={renewals} elapsed_ms={}",
        start.elapsed().as_millis()
    );
}
