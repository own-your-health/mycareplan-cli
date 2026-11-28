//! The binary the black-box tests run: this build's, or with `MYCAREPLAN_TEST_BIN`
//! (a path to the binary) an installed one (`make dogfood`), so a release is
//! checked through the same commands and error paths.

use assert_cmd::Command;

pub fn command() -> Command {
    match std::env::var_os("MYCAREPLAN_TEST_BIN").filter(|v| !v.is_empty()) {
        // Absolute, so a test that runs in another directory still finds it.
        Some(bin) => Command::new(std::path::absolute(&bin).expect("MYCAREPLAN_TEST_BIN is a path to the binary")),
        None => Command::cargo_bin("mycareplan").unwrap(),
    }
}
