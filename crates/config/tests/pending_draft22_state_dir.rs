// SPDX-License-Identifier: GPL-2.0-only

//! Draft.22 state_dir default. Adoption waits for Sean.

use octorsvpn_config::SYSTEM_STATE_DIR;

const PENDING: &str = "draft.22 CLI adoption (pending Sean approval)";

#[test]
#[ignore = "draft.22 CLI adoption (pending Sean approval)"]
fn draft22_state_dir_default_pending_sean_approval() {
    assert_eq!(
        SYSTEM_STATE_DIR, "/var/lib/octorsvpn",
        "{PENDING}: system state_dir default must be /var/lib/octorsvpn"
    );
}
