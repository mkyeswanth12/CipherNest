use clap::{Parser, Subcommand};
use std::path::PathBuf;

mod cli;
mod crypto;
mod key_registry;
mod tui;

use cli::{run_encrypt, run_decrypt, run_keygen, run_keygen_list, run_list, run_migrate, run_status, MigrateMode};
use tui::run_tui;

#[derive(Parser)]
#[command(name = "ciphernest")]
#[command(about = "CipherNest - Hybrid Encryption CLI/TUI", long_about = None)]
#[command(version = "0.1.0")]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,

    /// Path to RSA private key (PKCS#8 PEM format)
    #[arg(short = 'k', long, global = true, default_value_t = default_key_path())]
    key: String,

    /// Passphrase from stdin (use "-" to read from stdin)
    #[arg(long, global = true)]
    passphrase_stdin: bool,
}

#[derive(Subcommand)]
enum Commands {
    /// Encrypt a file or folder
    Encrypt {
        /// Source file or directory
        source: PathBuf,
        /// Destination (optional, defaults to source.ciphernest for files, source for folders)
        destination: Option<PathBuf>,
        /// Extension for encrypted files/folders (default: ciphernest)
        #[arg(long, default_value = "ciphernest")]
        extension: String,
    },
    /// Decrypt a file or folder
    Decrypt {
        /// Source encrypted file or directory
        source: PathBuf,
        /// Destination (optional, defaults to original name for files, source for folders)
        destination: Option<PathBuf>,
        /// Extension of the encrypted files (default: ciphernest)
        #[arg(long, default_value = "ciphernest")]
        extension: String,
    },
    /// Generate/reset RSA key pair (or list existing keys)
    Keygen {
        #[command(subcommand)]
        action: Option<KeygenCommands>,
    },
    /// Migrate a legacy (v1) vault database to VMK-based v2 encryption.
    /// Explicit only — normal unlock never migrates. Backup cleanup is a
    /// separate confirmed operation (--cleanup-backup).
    Migrate {
        /// Resume an interrupted migration (requires an existing journal)
        #[arg(long, conflicts_with_all = ["rollback", "cleanup_backup"])]
        resume: bool,
        /// Roll back an interrupted or completed-but-not-cleaned migration
        #[arg(long, conflicts_with_all = ["resume", "cleanup_backup"])]
        rollback: bool,
        /// Delete the retained legacy backup after full re-verification
        /// and interactive confirmation
        #[arg(long = "cleanup-backup", conflicts_with_all = ["resume", "rollback"])]
        cleanup_backup: bool,
    },
    /// Show session status
    Status,
    /// List encrypted files recorded in the vault database
    #[command(alias = "ls")]
    List {
        /// Only list files for this vault root path (default: all vaults)
        path: Option<PathBuf>,
        /// Show size, state and stored name for each file
        #[arg(short, long)]
        long: bool,
    },
}

#[derive(Subcommand)]
enum KeygenCommands {
    /// List generated and discovered RSA keys
    List,
}

fn default_key_path() -> String {
    default_key_path_buf().to_string_lossy().to_string()
}

pub fn default_key_path_buf() -> PathBuf {
    if let Some(home) = dirs::home_dir() {
        home.join(".ssh").join("ciphernest").join("keys").join("ciphernest_rsa_key")
    } else {
        PathBuf::from("keys").join("ciphernest_rsa_key")
    }
}

fn print_help() {
    println!("CipherNest - Hybrid Encryption CLI/TUI");
    println!();
    println!("USAGE:");
    println!("    ciphernest                    Launch TUI (default)");
    println!("    ciphernest --help             Show this help");
    println!("    ciphernest --version          Show version");
    println!("    ciphernest <COMMAND> [ARGS]   Run CLI command");
    println!();
    println!("COMMANDS:");
    println!("    encrypt <SRC> [DST] [--extension EXT]  Encrypt file or folder");
    println!("    decrypt <SRC> [DST] [--extension EXT]  Decrypt file or folder");
    println!("    keygen               Generate/reset RSA key pair (at -k/--key path, or default)");
    println!("    keygen list          List generated and discovered RSA keys");
    println!("    status               Show session status");
    println!("    ls [PATH] [-l]       List encrypted files in the vault database");
    println!("    migrate [--resume|--rollback|--cleanup-backup]  Migrate v1 vault DB to v2 (explicit only; backup cleanup is a separate confirmed step)");
    println!();
    println!("GLOBAL OPTIONS:");
    println!("    -k, --key <PATH>          Path to RSA private key [default: ~/.ssh/ciphernest/keys/ciphernest_rsa_key]");
    println!("    --passphrase-stdin        Read passphrase from stdin");
    println!("    -h, --help                Print help");
    println!("    -V, --version             Print version");
    println!();
    println!("PASSPHRASE:");
    println!("    Not accepted as CLI argument (security).");
    println!("    Use --passphrase-stdin or interactive prompt (default).");
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    
    // Check for --help or --version first (before any parsing)
    if args.iter().any(|a| a == "--help" || a == "-h") {
        print_help();
        return Ok(());
    }
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("ciphernest {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    
    // Check if no command given (only global flags or no args) -> launch TUI
    // A command is a subcommand like encrypt, decrypt, keygen, status
    let has_command = args.iter().skip(1).any(|a| {
        !a.starts_with('-') && matches!(a.as_str(), "encrypt" | "decrypt" | "keygen" | "status" | "ls" | "list" | "migrate")
    });
    
    if !has_command {
        // Launch TUI
        let passphrase = if args.iter().any(|a| a == "--passphrase-stdin") {
            use std::io::Read;
            let mut buf = String::new();
            std::io::stdin().read_to_string(&mut buf)?;
            Some(buf.trim().to_string())
        } else {
            None
        };
        
        let key_arg = args.iter().find(|a| *a == "-k" || *a == "--key")
            .and_then(|_| args.iter().skip_while(|a| *a != "-k" && *a != "--key").nth(1))
            .map(|s| s.to_string())
            .unwrap_or_else(default_key_path);
        
        let key_path = PathBuf::from(key_arg);
        return run_tui(&key_path, passphrase).await;
    }
    
    // Parse CLI commands
    let cli = Cli::parse();
    
    // Determine passphrase
    let passphrase = if cli.passphrase_stdin {
        use std::io::Read;
        let mut buf = String::new();
        std::io::stdin().read_to_string(&mut buf)?;
        Some(buf.trim().to_string())
    } else {
        None
    };
    
    let key_path = PathBuf::from(cli.key);
    
    match cli.command.unwrap() {
        Commands::Encrypt { source, destination, extension } => {
            run_encrypt(&key_path, passphrase, source, destination, &extension).await
        }
        Commands::Decrypt { source, destination, extension } => {
            run_decrypt(&key_path, passphrase, source, destination, &extension).await
        }
        Commands::Keygen { action: Some(KeygenCommands::List) } => run_keygen_list().await,
        Commands::Keygen { action: None } => run_keygen(&key_path, passphrase).await,
        Commands::Migrate { resume, rollback, cleanup_backup } => {
            let mode = if cleanup_backup {
                MigrateMode::CleanupBackup
            } else if rollback {
                MigrateMode::Rollback
            } else if resume {
                MigrateMode::Resume
            } else {
                MigrateMode::Migrate
            };
            match run_migrate(&key_path, passphrase, mode).await {
                Ok(code) => std::process::exit(code),
                Err(e) => {
                    eprintln!("{e:#}");
                    std::process::exit(5);
                }
            }
        }
        Commands::Status => run_status(&key_path, passphrase).await,
        Commands::List { path, long } => run_list(&key_path, passphrase, path, long).await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parses_keygen_variants() {
        let bare = Cli::try_parse_from(["ciphernest", "keygen"]).unwrap();
        assert!(matches!(bare.command, Some(Commands::Keygen { action: None })));

        let list = Cli::try_parse_from(["ciphernest", "keygen", "list"]).unwrap();
        assert!(matches!(
            list.command,
            Some(Commands::Keygen { action: Some(KeygenCommands::List) })
        ));

        let custom_after = Cli::try_parse_from(["ciphernest", "keygen", "-k", "/tmp/x"]).unwrap();
        assert_eq!(custom_after.key, "/tmp/x");
        assert!(matches!(custom_after.command, Some(Commands::Keygen { action: None })));

        let custom_before = Cli::try_parse_from(["ciphernest", "-k", "/tmp/x", "keygen"]).unwrap();
        assert_eq!(custom_before.key, "/tmp/x");
        assert!(matches!(custom_before.command, Some(Commands::Keygen { action: None })));
    }
}