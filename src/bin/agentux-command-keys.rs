//! The cryptography behind `deploy/scripts/keys.sh` (agentux ADR 0031,
//! agentux-protocol ADR 0022). It runs inside Command's image with no
//! network; keys come and go on stdin and stdout as `NAME=base64` lines
//! (see `agentux_command::keys`), never through files. The passphrase of
//! the sealed copy comes from `AGENTUX_KEYS_PASSPHRASE`.
//!
//!   agentux-command-keys generate             new keys, as lines
//!   agentux-command-keys anchor               the trust anchor of the keys on stdin
//!   agentux-command-keys check-token TOKEN    whether TOKEN carries that anchor
//!   agentux-command-keys seal                 the keys on stdin, sealed
//!   agentux-command-keys unseal               a sealed copy on stdin, as lines
//!   agentux-command-keys rotate-begin         the keys on stdin with a next signing key
//!   agentux-command-keys rotate-finish        the keys on stdin with the next key signing

use std::io::Read as _;

use agentux_command::keys::{self, Keys};

const USAGE: &str = "usage: agentux-command-keys generate | anchor | check-token TOKEN | seal | unseal | rotate-begin | rotate-finish";

fn main() {
    if let Err(e) = run() {
        eprintln!("agentux-command-keys: {e}");
        std::process::exit(1);
    }
}

fn stdin() -> Result<String, String> {
    let mut text = String::new();
    std::io::stdin()
        .read_to_string(&mut text)
        .map_err(|e| format!("cannot read stdin: {e}"))?;
    Ok(text)
}

fn passphrase() -> Result<String, String> {
    std::env::var("AGENTUX_KEYS_PASSPHRASE")
        .map_err(|_| "AGENTUX_KEYS_PASSPHRASE is not set".to_string())
}

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["generate"] => {
            let keys = Keys::generate(chrono::Utc::now().date_naive())?;
            print!("{}", keys.to_lines());
        }
        ["anchor"] => println!("{}", Keys::from_lines(&stdin()?)?.anchor()?),
        ["check-token", token] => {
            Keys::from_lines(&stdin()?)?.check_token(token)?;
            println!("the token carries this host's trust anchor");
        }
        ["seal"] => println!(
            "{}",
            keys::seal(&Keys::from_lines(&stdin()?)?, &passphrase()?)?
        ),
        ["unseal"] => print!("{}", keys::unseal(&stdin()?, &passphrase()?)?.to_lines()),
        ["rotate-begin"] => {
            let mut keys = Keys::from_lines(&stdin()?)?;
            keys.begin_rotation()?;
            print!("{}", keys.to_lines());
        }
        ["rotate-finish"] => {
            let mut keys = Keys::from_lines(&stdin()?)?;
            keys.finish_rotation()?;
            print!("{}", keys.to_lines());
        }
        _ => return Err(USAGE.into()),
    }
    Ok(())
}
