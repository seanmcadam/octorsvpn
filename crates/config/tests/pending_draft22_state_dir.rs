// SPDX-License-Identifier: GPL-2.0-only

//! Draft.22 state_dir default.

use octorsvpn_config::SYSTEM_STATE_DIR;

const PENDING: &str = "draft.22 CLI adoption";

#[test]
fn draft22_state_dir_default() {
    assert_eq!(
        SYSTEM_STATE_DIR, "/var/lib/octorsvpn",
        "{PENDING}: system state_dir default must be /var/lib/octorsvpn"
    );
}
