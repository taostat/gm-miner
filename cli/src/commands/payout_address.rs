//! `gmcli payout-address` — capture, confirm and display a coldkey-authorised
//! Base USDC payout address.

use std::io::{IsTerminal as _, Write as _};

use anyhow::{bail, Context as _, Result};
use gm_miner_cli::{
    client::{RegistryClient, PAYOUT_ADDRESS_CAPABILITY},
    notifications::escape_controls,
    table,
    types::{PayoutAddressChallenge, PayoutAddressEntry, PayoutAddressStatus},
};

const SET_COMMAND: &str = "gmcli payout-address set <0x…>";
const CONFIRM_COMMAND: &str = "gmcli payout-address confirm <signature>";

/// A best-effort payout lookup used by status and init. Explicit payout
/// commands keep using `require_capability` and surface errors directly.
#[derive(Debug, Clone)]
pub(crate) enum PayoutAddressLookup {
    Supported(PayoutAddressStatus),
    Unsupported,
    Unavailable,
}

/// Read payout status when the registry supports it, without making optional
/// enrichment a failure for callers such as `status` and `init`.
pub(crate) async fn lookup_optional_status(client: &mut RegistryClient) -> PayoutAddressLookup {
    if let Err(error) = client.require_capability(PAYOUT_ADDRESS_CAPABILITY).await {
        return if error
            .to_string()
            .contains("this registry does not support payout addresses yet")
        {
            PayoutAddressLookup::Unsupported
        } else {
            PayoutAddressLookup::Unavailable
        };
    }

    match client.get_payout_address().await {
        Ok(status) => PayoutAddressLookup::Supported(status),
        Err(_) => PayoutAddressLookup::Unavailable,
    }
}

/// Share the standalone command's interactive-signing policy: both streams
/// must be terminals before waiting for a coldkey signature.
#[must_use]
pub(crate) fn interactive_terminal() -> bool {
    terminal_policy(
        std::io::stdin().is_terminal(),
        std::io::stdout().is_terminal(),
    )
}

const fn terminal_policy(stdin_terminal: bool, stdout_terminal: bool) -> bool {
    stdin_terminal && stdout_terminal
}

pub(crate) fn status_lookup_line(lookup: &PayoutAddressLookup) -> String {
    match lookup {
        PayoutAddressLookup::Supported(status) => status_line(status),
        PayoutAddressLookup::Unsupported => {
            "Payout address: unsupported by this registry".to_owned()
        }
        PayoutAddressLookup::Unavailable => "Payout address: status unavailable".to_owned(),
    }
}

/// Set has an intentional successful pending state for scripts: the registry
/// challenge is created, and the operator can sign it outside gmcli.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SetOutcome {
    Confirmed,
    Pending,
}

/// Validate only the shape the CLI owns. EIP-55, zero-address and token
/// contract checks remain authoritative in the registry.
pub(crate) fn validate_address_shape(address: &str) -> Result<()> {
    let bytes = address.as_bytes();
    if bytes.len() != 42
        || !bytes.starts_with(b"0x")
        || !bytes[2..].iter().all(u8::is_ascii_hexdigit)
    {
        bail!(
            "address must be 0x followed by exactly 40 hexadecimal characters; run `gmcli payout-address set <0x…>` with a Base USDC destination"
        );
    }
    Ok(())
}

/// Request the registry-built challenge, then either prompt for the signature
/// on a terminal or return the documented pending state for non-TTY use.
pub(crate) async fn cmd_payout_address_set(
    client: &mut RegistryClient,
    address: &str,
    terminal: bool,
) -> Result<SetOutcome> {
    validate_address_shape(address)?;
    client.require_capability(PAYOUT_ADDRESS_CAPABILITY).await?;

    let challenge = client.create_payout_address_challenge(address).await?;
    let wallet_name = client
        .config
        .registered_hotkey()
        .and_then(|record| record.wallet_name.as_deref())
        .unwrap_or("<coldkey-wallet>");
    print!("{}", render_challenge(&challenge, wallet_name));

    if !terminal {
        println!("Next: {CONFIRM_COMMAND}");
        return Ok(SetOutcome::Pending);
    }

    let Some(signature) = prompt_signature()? else {
        println!("No signature entered. Next: {CONFIRM_COMMAND}");
        return Ok(SetOutcome::Pending);
    };
    let status = client.confirm_payout_address(&signature).await?;
    println!("{}", render_confirmation(&status));
    Ok(SetOutcome::Confirmed)
}

pub(crate) async fn cmd_payout_address_confirm(
    client: &mut RegistryClient,
    signature: &str,
) -> Result<()> {
    client.require_capability(PAYOUT_ADDRESS_CAPABILITY).await?;
    let status = client.confirm_payout_address(signature).await?;
    print!("{}", render_confirmation(&status));
    Ok(())
}

pub(crate) async fn cmd_payout_address_show(client: &mut RegistryClient) -> Result<()> {
    client.require_capability(PAYOUT_ADDRESS_CAPABILITY).await?;
    let status = client.get_payout_address().await?;
    print!("{}", render_show(&status));
    Ok(())
}

pub(crate) fn status_line(status: &PayoutAddressStatus) -> String {
    status.current.as_ref().map_or_else(
        || format!("Payout address: not set — {SET_COMMAND}"),
        |current| {
            format!(
                "Payout address: {} (Base USDC)",
                escape_controls(&current.address)
            )
        },
    )
}

pub(crate) fn render_challenge(challenge: &PayoutAddressChallenge, wallet_name: &str) -> String {
    let address = escape_controls(&challenge.address);
    let coldkey = escape_controls(&challenge.coldkey);
    let message = escape_controls(&challenge.message);
    let expires_at = escape_controls(&challenge.expires_at);
    let placeholder = wallet_name == "<coldkey-wallet>";
    let wallet_name = shell_word(&escape_controls(wallet_name));
    let message = shell_single_quote(&message);
    let mut rendered = format!(
        "Payout address challenge:\n  Address : {address}\n  Coldkey : {coldkey}\n  Expires : {expires_at}\n\nExact btcli command (gmcli never signs):\n  btcli wallet sign --wallet-name {wallet_name} --no-use-hotkey --message {message}\n"
    );
    if placeholder {
        rendered.push_str(
            "Replace `<coldkey-wallet>` with your coldkey wallet name before running the command.\n",
        );
    }
    rendered
}

fn shell_word(value: &str) -> String {
    if value
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
    {
        value.to_owned()
    } else {
        shell_single_quote(value)
    }
}

fn shell_single_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

fn render_confirmation(status: &PayoutAddressStatus) -> String {
    status.current.as_ref().map_or_else(
        || "Payout address signature accepted by the registry.\n".to_owned(),
        |current| {
            format!(
                "Payout address set to {} (Base USDC), authorised by coldkey {}.\n",
                escape_controls(&current.address),
                escape_controls(&current.coldkey)
            )
        },
    )
}

pub(crate) fn render_show(status: &PayoutAddressStatus) -> String {
    let mut output = String::from("Payout address (Base USDC)\n\nCurrent:\n");
    match status.current.as_ref() {
        Some(entry) => append_entry_table(&mut output, std::slice::from_ref(entry)),
        None => output.push_str("  none\n"),
    }
    output.push_str("\nPending:\n");
    match status.pending.as_ref() {
        Some(pending) => {
            let rows = vec![vec![
                escape_controls(&pending.address),
                escape_controls(&pending.expires_at),
            ]];
            append_table(&mut output, &["ADDRESS", "EXPIRES"], &rows);
        }
        None => output.push_str("  none\n"),
    }
    output.push_str("\nHistory:\n");
    if status.history.is_empty() {
        output.push_str("  none\n");
    } else {
        append_entry_table(&mut output, &status.history);
    }
    output
}

fn append_entry_table(output: &mut String, entries: &[PayoutAddressEntry]) {
    let rows = entries
        .iter()
        .map(|entry| {
            vec![
                escape_controls(&entry.chain),
                escape_controls(&entry.asset),
                escape_controls(&entry.address),
                escape_controls(&entry.coldkey),
                escape_controls(&entry.set_at),
            ]
        })
        .collect::<Vec<_>>();
    append_table(
        output,
        &["CHAIN", "ASSET", "ADDRESS", "COLDKEY", "SET AT"],
        &rows,
    );
}

fn append_table(output: &mut String, headers: &[&str], rows: &[Vec<String>]) {
    for line in table::render(headers, rows) {
        output.push_str("  ");
        output.push_str(&line);
        output.push('\n');
    }
}

fn prompt_signature() -> Result<Option<String>> {
    print!("Coldkey signature: ");
    std::io::stdout()
        .flush()
        .context("flush payout-address signature prompt")?;
    let mut signature = String::new();
    let count = std::io::stdin()
        .read_line(&mut signature)
        .context("read payout-address signature")?;
    if count == 0 {
        return Ok(None);
    }
    let signature = signature.trim();
    Ok((!signature.is_empty()).then(|| signature.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::{
        render_challenge, render_confirmation, render_show, shell_single_quote, status_line,
        terminal_policy, validate_address_shape,
    };
    use gm_miner_cli::types::{
        PayoutAddressChallenge, PayoutAddressEntry, PayoutAddressStatus, PendingPayoutAddress,
    };

    const ADDRESS: &str = "0x1111111111111111111111111111111111111111";
    const COLDKEY: &str = "5ColdkeyExample";

    fn empty_status() -> PayoutAddressStatus {
        PayoutAddressStatus {
            current: None,
            pending: None,
            history: Vec::new(),
        }
    }

    #[test]
    fn address_validation_accepts_only_the_registry_input_shape() {
        assert!(validate_address_shape(ADDRESS).is_ok());
        assert!(validate_address_shape(&ADDRESS.to_ascii_uppercase()).is_err());
        assert!(validate_address_shape("1111111111111111111111111111111111111111").is_err());
        assert!(validate_address_shape("0x111111111111111111111111111111111111111g").is_err());
        assert!(validate_address_shape("0x1111").is_err());
    }

    #[test]
    fn challenge_output_uses_registry_address_and_the_exact_btcli_command() {
        let challenge = PayoutAddressChallenge {
            message: "gm-payout-address/v1|network=testnet|nonce=01ABC".to_owned(),
            coldkey: COLDKEY.to_owned(),
            address: "0x1111111111111111111111111111111111111111".to_owned(),
            expires_at: "2026-12-01T10:00:00Z".to_owned(),
        };
        let configured = render_challenge(&challenge, "wallet-prod");
        assert!(configured.contains(&format!("Address : {}", challenge.address)));
        assert!(configured.contains(&format!("Coldkey : {COLDKEY}")));
        assert!(configured.contains(&format!(
            "btcli wallet sign --wallet-name wallet-prod --no-use-hotkey --message '{}'",
            challenge.message
        )));
        let placeholder = render_challenge(&challenge, "<coldkey-wallet>");
        assert!(placeholder.contains(&format!(
            "btcli wallet sign --wallet-name '<coldkey-wallet>' --no-use-hotkey --message '{}'",
            challenge.message
        )));
        assert!(
            placeholder.contains(
                "Replace `<coldkey-wallet>` with your coldkey wallet name before running the command."
            ),
            "{placeholder}"
        );
    }

    #[test]
    fn every_rendered_registry_field_is_escaped_before_terminal_output() {
        const CONTROLLED: &str = "registry\u{001b}[2J\u{202e}\nfield";
        const ESCAPED: &str = "registry\\u{1b}[2J\\u{202e}\\nfield";

        let challenge = PayoutAddressChallenge {
            message: CONTROLLED.to_owned(),
            coldkey: CONTROLLED.to_owned(),
            address: CONTROLLED.to_owned(),
            expires_at: CONTROLLED.to_owned(),
        };
        let rendered_challenge = render_challenge(&challenge, "wallet");
        assert_eq!(rendered_challenge.matches(ESCAPED).count(), 4);
        assert!(!rendered_challenge.contains('\u{001b}'));
        assert!(!rendered_challenge.contains('\u{202e}'));

        let entry = PayoutAddressEntry {
            chain: CONTROLLED.to_owned(),
            asset: CONTROLLED.to_owned(),
            address: CONTROLLED.to_owned(),
            coldkey: CONTROLLED.to_owned(),
            set_at: CONTROLLED.to_owned(),
        };
        let status = PayoutAddressStatus {
            current: Some(entry.clone()),
            pending: Some(PendingPayoutAddress {
                address: CONTROLLED.to_owned(),
                expires_at: CONTROLLED.to_owned(),
            }),
            history: vec![entry],
        };

        let rendered_status = status_line(&status);
        assert_eq!(rendered_status.matches(ESCAPED).count(), 1);
        assert!(!rendered_status.contains('\u{001b}'));
        assert!(!rendered_status.contains('\u{202e}'));

        let rendered_confirmation = render_confirmation(&status);
        assert_eq!(rendered_confirmation.matches(ESCAPED).count(), 2);
        assert!(!rendered_confirmation.contains('\u{001b}'));
        assert!(!rendered_confirmation.contains('\u{202e}'));

        let rendered_show = render_show(&status);
        assert_eq!(rendered_show.matches(ESCAPED).count(), 12);
        assert!(!rendered_show.contains('\u{001b}'));
        assert!(!rendered_show.contains('\u{202e}'));
    }

    #[test]
    fn shell_quote_preserves_message_content_without_opening_a_quote() {
        assert_eq!(shell_single_quote("part'of"), "'part'\\''of'");
    }

    #[test]
    fn signing_is_interactive_only_when_both_standard_streams_are_terminals() {
        assert!(terminal_policy(true, true));
        assert!(!terminal_policy(true, false));
        assert!(!terminal_policy(false, true));
        assert!(!terminal_policy(false, false));
    }

    #[test]
    fn status_line_names_set_and_unset_states() {
        assert_eq!(
            status_line(&empty_status()),
            "Payout address: not set — gmcli payout-address set <0x…>"
        );
        let mut status = empty_status();
        status.current = Some(PayoutAddressEntry {
            chain: "base".to_owned(),
            asset: "usdc".to_owned(),
            address: ADDRESS.to_owned(),
            coldkey: COLDKEY.to_owned(),
            set_at: "now".to_owned(),
        });
        assert_eq!(
            status_line(&status),
            format!("Payout address: {ADDRESS} (Base USDC)")
        );
    }

    #[test]
    fn show_renders_current_pending_history_and_an_empty_state() {
        let empty = render_show(&empty_status());
        assert!(empty.contains("Current:\n  none"), "{empty}");
        assert!(empty.contains("Pending:\n  none"), "{empty}");
        assert!(empty.contains("History:\n  none"), "{empty}");

        let entry = PayoutAddressEntry {
            chain: "base".to_owned(),
            asset: "usdc".to_owned(),
            address: ADDRESS.to_owned(),
            coldkey: COLDKEY.to_owned(),
            set_at: "2026-12-01T10:00:00Z".to_owned(),
        };
        let status = PayoutAddressStatus {
            current: Some(entry.clone()),
            pending: Some(PendingPayoutAddress {
                address: "0x2222222222222222222222222222222222222222".to_owned(),
                expires_at: "2026-12-01T11:00:00Z".to_owned(),
            }),
            history: vec![entry],
        };
        let rendered = render_show(&status);
        let current_section = rendered
            .split_once("Current:\n")
            .and_then(|(_, after_current)| after_current.split_once("\nPending:"))
            .map(|(section, _)| section);
        let expected_rows = gm_miner_cli::table::render(
            &["CHAIN", "ASSET", "ADDRESS", "COLDKEY", "SET AT"],
            &[vec![
                "base".to_owned(),
                "usdc".to_owned(),
                ADDRESS.to_owned(),
                COLDKEY.to_owned(),
                "2026-12-01T10:00:00Z".to_owned(),
            ]],
        )
        .join("\n  ");
        let expected_current = format!("  {expected_rows}\n");
        assert_eq!(current_section, Some(expected_current.as_str()));
        for expected in [
            "Current:",
            "Pending:",
            "History:",
            ADDRESS,
            COLDKEY,
            "2026-12-01T11:00:00Z",
        ] {
            assert!(
                rendered.contains(expected),
                "missing {expected:?}: {rendered}"
            );
        }
    }
}
