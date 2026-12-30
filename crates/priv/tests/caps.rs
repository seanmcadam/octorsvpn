// SPDX-License-Identifier: GPL-2.0-only

//! Capability names, sets, and injected sources.

use octorsvpn_priv::{CapSet, Capability, EffectiveCaps, LinuxCaps, StaticCaps};

#[test]
fn capability_labels_bits_and_display() {
    assert_eq!(Capability::NetBindService.as_str(), "CAP_NET_BIND_SERVICE");
    assert_eq!(Capability::NetAdmin.as_str(), "CAP_NET_ADMIN");
    assert_eq!(
        Capability::NetBindService.setcap_name(),
        "cap_net_bind_service"
    );
    assert_eq!(Capability::NetAdmin.setcap_name(), "cap_net_admin");
    assert_eq!(Capability::NetBindService.bit(), 10);
    assert_eq!(Capability::NetAdmin.bit(), 12);
    assert_eq!(Capability::NetAdmin.to_string(), "CAP_NET_ADMIN");
    assert_eq!(Capability::ALL.len(), 2);
}

#[test]
fn capset_insert_contains_iter_and_injected_sources() {
    let mut caps = CapSet::empty();
    assert!(!caps.contains(Capability::NetAdmin));
    caps.insert(Capability::NetAdmin);
    caps.insert(Capability::NetBindService);
    assert!(caps.contains(Capability::NetAdmin));
    let held: Vec<_> = caps.iter().collect();
    assert_eq!(held.len(), 2);

    let all = CapSet::all_tracked();
    assert!(all.contains(Capability::NetBindService));
    assert!(all.contains(Capability::NetAdmin));

    let from = CapSet::from_caps([Capability::NetAdmin]);
    assert!(
        from.effective_caps()
            .unwrap()
            .contains(Capability::NetAdmin)
    );

    let injected = StaticCaps::new(CapSet::from_caps([Capability::NetBindService]));
    let got = injected.effective_caps().unwrap();
    assert!(got.contains(Capability::NetBindService));
    assert!(!got.contains(Capability::NetAdmin));
}

#[test]
fn linux_caps_reads_the_calling_thread() {
    let caps = LinuxCaps.effective_caps().expect("capget");
    // Unprivileged CI may hold neither capability. The call itself must succeed.
    let _ = caps.contains(Capability::NetAdmin);
}
