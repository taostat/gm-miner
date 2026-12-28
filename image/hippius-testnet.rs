//! Image-only entry point. Keep the measured Compose command, without the operator CLI.
use anyhow::{ensure, Result};
use gm_miner_cli::hippius_start::{run, Mode};

fn main() -> Result<()> {
    let mut args = std::env::args_os().skip(1);
    ensure!(
        args.next().as_deref() == Some("hippius-start".as_ref())
            && args.next().as_deref() == Some("--testnet-canary".as_ref())
            && args.next().is_none(),
        "expected hippius-start --testnet-canary"
    );
    ensure!(
        std::env::var("GM_NETWORK").as_deref() == Ok("testnet"),
        "testnet is required"
    );
    run(Mode::Canary)
}
