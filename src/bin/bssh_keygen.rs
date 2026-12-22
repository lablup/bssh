// Copyright 2025 Lablup Inc. and Jeongkyu Shin
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! bssh-keygen binary - SSH key pair generation tool
//!
//! This binary provides a command-line interface for generating SSH key pairs
//! in OpenSSH format, supporting ECDSA (NIST P-256, P-384, P-521), Ed25519,
//! and RSA algorithms. Like OpenSSH, the default is ECDSA P-384.
//!
//! # Usage
//!
//! ```bash
//! # Generate ECDSA P-384 key (default) at ~/.ssh/id_ecdsa
//! bssh-keygen
//!
//! # Generate ECDSA P-256 key
//! bssh-keygen -t ecdsa -b 256
//!
//! # Generate Ed25519 key with custom output path
//! bssh-keygen -t ed25519 -f ~/.ssh/my_key
//!
//! # Generate RSA key with 4096 bits
//! bssh-keygen -t rsa -b 4096
//!
//! # Generate key with custom comment
//! bssh-keygen -C "user@hostname"
//! ```

use anyhow::{Context, Result};
use bssh::keygen;
use bssh::security::prompt_secret;
use bssh::utils::logging;
use clap::{ArgAction, Parser};
use std::io::{self, Write};
use std::path::PathBuf;
use std::time::Duration;
use zeroize::Zeroizing;

/// Default RSA key size in bits when `-b` is not given
const DEFAULT_RSA_BITS: u32 = 4096;

/// How long a signal may take to end the process after an interrupted prompt.
const INTERRUPT_CLEANUP_LIMIT: Duration = Duration::from_secs(5);

/// Broadcast SSH Key Generator - Generate SSH key pairs in OpenSSH format
#[derive(Parser, Debug)]
#[command(name = "bssh-keygen")]
#[command(version)]
#[command(about = "Generate SSH key pairs in OpenSSH format", long_about = None)]
struct Cli {
    /// Key type: ecdsa (default), ed25519, rsa, mldsa44-ed25519, mldsa87-p384,
    /// ed25519-sk, or ecdsa-sk
    #[arg(
        short = 't',
        long = "type",
        default_value = "ecdsa",
        value_name = "TYPE"
    )]
    key_type: String,

    /// Output file path (default: ~/.ssh/id_<type>)
    #[arg(short = 'f', long = "file", value_name = "FILE")]
    output: Option<PathBuf>,

    /// Key bits. RSA: 2048-16384, default 4096; ECDSA: 256, 384, or 521,
    /// default 384. Ignored for ed25519 and the mldsa types.
    #[arg(short = 'b', long = "bits", value_name = "BITS")]
    bits: Option<u32>,

    /// Comment for the key
    #[arg(short = 'C', long = "comment", value_name = "COMMENT")]
    comment: Option<String>,

    /// Download resident security keys to the current directory (prompts for PIN)
    #[arg(short = 'K', long = "download-resident", conflicts_with = "output")]
    download_resident: bool,

    /// Security-key provider: internal (default), library path, or $VARIABLE
    #[arg(short = 'w', long = "provider", value_name = "PROVIDER")]
    provider: Option<String>,

    /// Security-key option: application=ssh:NAME, resident, verify-required,
    /// no-touch-required, user=NAME, challenge=FILE, or device=PATH.
    /// write-attestation=FILE is explicitly unsupported.
    #[arg(short = 'O', value_name = "OPTION")]
    sk_options: Vec<String>,

    /// Overwrite existing files without prompting
    #[arg(short = 'y', long = "yes")]
    yes: bool,

    /// Quiet mode (no output except errors)
    #[arg(short = 'q', long = "quiet")]
    quiet: bool,

    /// Verbosity level (-v, -vv, -vvv)
    #[arg(short, long, action = ArgAction::Count)]
    verbose: u8,
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    // Remove a staged private key if the process is interrupted.
    keygen::files::install_interrupt_cleanup()?;

    // Initialize logging based on verbosity (only if not quiet)
    if !cli.quiet {
        logging::init_logging_console_only(cli.verbose);
    }

    if cli.download_resident || matches!(cli.key_type.as_str(), "ed25519-sk" | "ecdsa-sk") {
        return run_security_key(&cli);
    }
    anyhow::ensure!(
        cli.provider.is_none() && cli.sk_options.is_empty(),
        "-w and -O require a security-key type or -K"
    );

    // Validate key type early
    let key_type = cli.key_type.to_lowercase();
    let mldsa_type = keygen::mldsa::MlDsaKeyType::from_name(&key_type);
    if mldsa_type.is_none() && !matches!(key_type.as_str(), "ecdsa" | "ed25519" | "rsa") {
        anyhow::bail!(
            "Unknown key type: '{}'. Supported types: ecdsa (default), ed25519, rsa, mldsa44-ed25519, mldsa87-p384, ed25519-sk, ecdsa-sk",
            cli.key_type
        );
    }

    // Resolve and validate the key size before any prompt or file write
    let bits = resolve_bits(&key_type, cli.bits)?;

    // Determine output path
    let output = match cli.output {
        Some(path) => path,
        None => {
            let home = dirs::home_dir().context("Cannot determine home directory")?;
            let ssh_dir = home.join(".ssh");

            // Ensure .ssh directory exists with proper permissions
            if !ssh_dir.exists() {
                create_ssh_directory(&ssh_dir)?;
            }

            match key_type.as_str() {
                "ecdsa" => ssh_dir.join("id_ecdsa"),
                "ed25519" => ssh_dir.join("id_ed25519"),
                "rsa" => ssh_dir.join("id_rsa"),
                _ => ssh_dir.join(mldsa_type.expect("validated key type").default_file_name()),
            }
        }
    };

    ensure_parent_dir(&output)?;

    // Refuse symlinks and non-regular files at either half (even with -y),
    // and confirm before replacing an existing key pair.
    let Some(overwrite) = confirm_output(&output, cli.yes)? else {
        if !cli.quiet {
            println!("Aborted.");
        }
        return Ok(());
    };

    // Generate the key. Existing files are replaced only when -y was given or
    // the prompt was confirmed; otherwise a file that appears meanwhile is
    // refused rather than overwritten.
    let result = keygen::generate_with_overwrite(
        &key_type,
        &output,
        bits,
        cli.comment.as_deref(),
        overwrite,
    )?;

    // Display output
    if !cli.quiet {
        println!("Your identification has been saved in {}", output.display());
        println!("Your public key has been saved in {}.pub", output.display());
        println!("The key fingerprint is:");
        println!("{}", result.fingerprint);

        // Display public key for convenience
        println!("\nThe key's randomart image is not displayed (not implemented).");
        println!("\nPublic key:");
        println!("{}", result.public_key_openssh);
    }

    Ok(())
}

/// Resolve `-b` for a software key type and validate it.
///
/// ECDSA defaults to 384 bits and RSA to 4096 bits. Ed25519 has a fixed size,
/// so `-b` is ignored for it, as OpenSSH does.
fn resolve_bits(key_type: &str, bits: Option<u32>) -> Result<u32> {
    match key_type {
        "ecdsa" => {
            let bits = bits.unwrap_or(keygen::ecdsa::DEFAULT_ECDSA_BITS);
            keygen::ecdsa::validate_bits(bits)?;
            Ok(bits)
        }
        "rsa" => {
            let bits = bits.unwrap_or(DEFAULT_RSA_BITS);
            keygen::rsa::validate_bits(bits)?;
            Ok(bits)
        }
        _ => Ok(0),
    }
}

/// Create the .ssh directory with proper permissions (0700)
fn create_ssh_directory(path: &PathBuf) -> Result<()> {
    #[cfg(unix)]
    {
        use std::fs;
        use std::os::unix::fs::DirBuilderExt;

        fs::DirBuilder::new()
            .mode(0o700) // drwx------ (owner only)
            .create(path)
            .with_context(|| format!("Failed to create .ssh directory: {}", path.display()))?;
    }

    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(path)
            .with_context(|| format!("Failed to create .ssh directory: {}", path.display()))?;
    }

    Ok(())
}

/// Create a missing parent directory of `output` owner-only (0700 on Unix).
fn ensure_parent_dir(output: &std::path::Path) -> Result<()> {
    match output.parent().filter(|path| !path.as_os_str().is_empty()) {
        Some(parent) if !parent.exists() => keygen::files::create_private_dir(parent),
        _ => Ok(()),
    }
}

/// Check both key files and ask before replacing existing ones.
///
/// Returns `None` when the user declines, otherwise whether existing files
/// may be replaced.
fn confirm_output(path: &std::path::Path, yes: bool) -> Result<Option<bool>> {
    use keygen::files::{check_output, public_path};
    // Inspect both files, including dangling links, before any prompt.
    check_output(path, true)?;
    if yes {
        return Ok(Some(true));
    }
    let public = public_path(path);
    if !path.exists() && !public.exists() {
        return Ok(Some(false));
    }
    print!(
        "{} or {} already exists. Overwrite? (y/n) ",
        path.display(),
        public.display()
    );
    io::stdout().flush()?;
    let mut response = String::new();
    io::stdin().read_line(&mut response)?;
    Ok(response.trim().eq_ignore_ascii_case("y").then_some(true))
}

/// Ask for the PIN of the authenticator.
fn prompt_pin() -> Result<Zeroizing<String>> {
    let pin = prompt_secret("Enter PIN for authenticator: ");
    if matches!(&pin, Err(error) if error.kind() == io::ErrorKind::Interrupted) {
        // The thread of `install_interrupt_cleanup` is about to end the process
        // with the signal. Returning an error first would hide that. The limit
        // only matters if the thread does not get that far.
        std::thread::sleep(INTERRUPT_CLEANUP_LIMIT);
    }
    pin.context("Cannot read the PIN from the terminal or the askpass program")
}

fn run_security_key(cli: &Cli) -> Result<()> {
    use bssh::ssh::security_key::{
        SecurityKeyError, SkAlgorithm, open_provider, resolve_provider_from_env,
    };
    use keygen::security_key::{self as sk, EnrollmentOptions};

    let options = EnrollmentOptions::parse(&cli.sk_options)?;
    if cli.download_resident {
        anyhow::ensure!(
            cli.sk_options
                .iter()
                .all(|option| option.starts_with("device=")),
            "-K only accepts the device security-key option"
        );
        let provider = open_provider(&resolve_provider_from_env(cli.provider.as_deref()))?;
        let pin = prompt_pin()?;
        if !cli.quiet {
            println!("You may need to touch your authenticator to authorize key download.");
        }
        let keys = provider.load_resident_keys(Some(pin.as_str()), options.device.as_deref())?;
        drop(pin);
        if keys.is_empty() && !cli.quiet {
            println!("No keys to download");
        }
        let directory = std::env::current_dir()?;
        let names = sk::resident_filenames(&keys);
        for (key, name) in keys.into_iter().zip(names) {
            let path = directory.join(name);
            let Some(overwrite) = confirm_output(&path, cli.yes)? else {
                break;
            };
            let saved = sk::save_resident_at(key, &path, overwrite)?;
            if !cli.quiet {
                println!(
                    "Saved security key to {}\n{}",
                    saved.path.display(),
                    saved.fingerprint
                );
            }
        }
        return Ok(());
    }
    let (algorithm, basename) = match cli.key_type.as_str() {
        "ed25519-sk" => (SkAlgorithm::Ed25519, "id_ed25519_sk"),
        "ecdsa-sk" => (SkAlgorithm::EcdsaSha2NistP256, "id_ecdsa_sk"),
        _ => anyhow::bail!("Unsupported security-key type"),
    };
    let output = match &cli.output {
        Some(path) => path.clone(),
        None => {
            let directory = dirs::home_dir()
                .context("Cannot determine home directory")?
                .join(".ssh");
            if !directory.exists() {
                create_ssh_directory(&directory)?;
            }
            directory.join(basename)
        }
    };
    ensure_parent_dir(&output)?;
    let Some(overwrite) = confirm_output(&output, cli.yes)? else {
        return Ok(());
    };
    let challenge = options.challenge_bytes()?;
    let request = options.request(algorithm, &challenge);
    request.validate()?;
    let provider = open_provider(&resolve_provider_from_env(cli.provider.as_deref()))?;
    if !cli.quiet {
        println!("You may need to touch your authenticator to authorize key generation.");
    }
    let result = sk::generate(
        provider.as_ref(),
        &request,
        None,
        &output,
        cli.comment.as_deref(),
        overwrite,
    );
    let saved = match result {
        Err(error)
            if matches!(
                error.downcast_ref::<SecurityKeyError>(),
                Some(SecurityKeyError::PinRequired)
            ) =>
        {
            let pin = prompt_pin()?;
            sk::generate(
                provider.as_ref(),
                &request,
                Some(pin.as_str()),
                &output,
                cli.comment.as_deref(),
                overwrite,
            )?
        }
        result => result?,
    };
    if !cli.quiet {
        println!(
            "Your identification has been saved in {}",
            saved.path.display()
        );
        println!(
            "Your public key has been saved in {}",
            sk::public_path(&saved.path).display()
        );
        println!(
            "The key fingerprint is:\n{}\n\nPublic key:\n{}",
            saved.fingerprint, saved.public_key_openssh
        );
    }
    Ok(())
}

#[cfg(test)]
#[path = "tests/keygen.rs"]
mod tests;
