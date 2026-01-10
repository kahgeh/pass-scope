mod db;
mod pass;

use anyhow::{bail, Context, Result};
use chrono::{Duration, Utc};
use clap::{Parser, Subcommand};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use crate::db::Database;

#[derive(Parser)]
#[command(name = "pass-scope")]
#[command(about = "Get secrets from pass with auto-cleanup of .ps.<env>.env files")]
#[command(version)]
#[command(after_help = r#"EXAMPLES:
    # Get a single secret (saves to .ps.local.env)
    pass-scope get api/tokens/GROQ_API_KEY

    # Get secrets for production (saves to .ps.prod.env)
    pass-scope get api/tokens/GROQ_API_KEY --env prod

    # Get multiple secrets with wildcard
    pass-scope get "api/tokens/*"

    # Get secrets as JSON
    pass-scope get "api/tokens/*" --json

    # Also write to files in a directory
    pass-scope get "api/*" -o /tmp/secrets/

    # Copy .ps.local.env to another location
    pass-scope copy-to /tmp/myproject/

    # Copy .ps.prod.env to another location
    pass-scope copy-to /tmp/deploy/ --env prod

    # List tracked files
    pass-scope list

    # Clean up expired files
    pass-scope cleanup
"#)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Get a secret from pass and save to .ps.<env>.env
    #[command(after_help = r#"EXAMPLES:
    pass-scope get api/tokens/GROQ_API_KEY      # Saves to .ps.local.env
    pass-scope get "api/tokens/*"               # Multiple secrets (wildcard)
    pass-scope get "api/tokens/*" --json        # Output as JSON
    pass-scope get "api/*" -o /tmp/secrets/     # Also write to directory
    pass-scope get api/key --env prod           # Save to .ps.prod.env
"#)]
    Get {
        /// Secret key or glob pattern (e.g., api/key, "api/tokens/*")
        key: String,

        /// Environment name (creates .ps.<env>.env, default: local)
        #[arg(long, default_value = "local")]
        env: String,

        /// Also output to file (single key) or directory (wildcard)
        #[arg(short, long)]
        output: Option<PathBuf>,

        /// Output as JSON instead of KEY=value format
        #[arg(long)]
        json: bool,

        /// Time-to-live for cleanup (e.g., 1h, 30m, 8h, 1d)
        #[arg(long, default_value = "8h")]
        ttl: String,

        /// Show verbose output
        #[arg(short, long)]
        verbose: bool,
    },

    /// Clean up expired .ps.env files
    Cleanup {
        /// Remove all tracked files, not just expired ones
        #[arg(long)]
        force: bool,
    },

    /// List tracked .ps.env files pending cleanup
    List,

    /// Copy current .ps.<env>.env to another location and track it
    #[command(name = "copy-to")]
    CopyTo {
        /// Destination path for the .ps.<env>.env file
        dest: PathBuf,

        /// Environment name (copies .ps.<env>.env, default: local)
        #[arg(long, default_value = "local")]
        env: String,

        /// Time-to-live for the copied file (e.g., 1h, 30m, 8h, 1d)
        #[arg(long, default_value = "8h")]
        ttl: String,
    },

    /// Manage scheduled cleanup
    Schedule {
        #[command(subcommand)]
        action: ScheduleAction,
    },
}

#[derive(Subcommand)]
enum ScheduleAction {
    /// Install launchd job for periodic cleanup
    Install,
    /// Remove launchd job
    Remove,
    /// Check if scheduled job is active
    Status,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let db = Database::new().await?;

    match cli.command {
        Commands::Get {
            key,
            env,
            output,
            json,
            ttl,
            verbose,
        } => cmd_get(&db, &key, &env, output, json, &ttl, verbose).await,
        Commands::Cleanup { force } => cmd_cleanup(&db, force).await,
        Commands::List => cmd_list(&db).await,
        Commands::CopyTo { dest, env, ttl } => cmd_copy_to(&db, dest, &env, &ttl).await,
        Commands::Schedule { action } => cmd_schedule(action),
    }
}

/// Check if scheduled cleanup is installed, install/update silently if needed
fn ensure_schedule_installed(verbose: bool) {
    let plist_name = "com.pass-scope.cleanup";
    let plist_path = match dirs::home_dir() {
        Some(home) => home
            .join("Library/LaunchAgents")
            .join(format!("{}.plist", plist_name)),
        None => return,
    };

    let binary_path = match std::env::current_exe() {
        Ok(p) => p,
        Err(_) => return,
    };

    let binary_path_str = binary_path.display().to_string();

    // Check if already installed with correct binary path
    if plist_path.exists() {
        if let Ok(content) = fs::read_to_string(&plist_path) {
            if content.contains(&binary_path_str) {
                // Already installed with correct binary
                return;
            }
            // Binary path changed - need to update
            // Unload old job first
            let _ = std::process::Command::new("launchctl")
                .args(["unload", &plist_path.to_string_lossy()])
                .output();
        }
    }

    let plist_content = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{}</string>
    <key>ProgramArguments</key>
    <array>
        <string>{}</string>
        <string>cleanup</string>
    </array>
    <key>StartInterval</key>
    <integer>3600</integer>
    <key>RunAtLoad</key>
    <true/>
    <key>StandardOutPath</key>
    <string>/tmp/pass-scope-cleanup.log</string>
    <key>StandardErrorPath</key>
    <string>/tmp/pass-scope-cleanup.log</string>
</dict>
</plist>
"#,
        plist_name, binary_path_str
    );

    // Ensure LaunchAgents directory exists
    if let Some(parent) = plist_path.parent() {
        let _ = fs::create_dir_all(parent);
    }

    // Write plist and load it (silently ignore errors)
    if fs::write(&plist_path, plist_content).is_ok() {
        let _ = std::process::Command::new("launchctl")
            .args(["load", "-w", &plist_path.to_string_lossy()])
            .output();
        if verbose {
            eprintln!("Auto-installed scheduled cleanup (runs hourly)");
        }
    }
}

/// Validate secret key to prevent path traversal and injection attacks
fn validate_secret_key(key: &str) -> Result<()> {
    if key.contains("..") {
        bail!("Invalid secret key: path traversal detected");
    }
    if key.starts_with('/') {
        bail!("Invalid secret key: absolute paths not allowed");
    }
    if key.starts_with('-') {
        bail!("Invalid secret key: cannot start with dash");
    }
    // Allow alphanumeric, slash, underscore, dash, dot, asterisk (for patterns), question mark
    for c in key.chars() {
        if !c.is_alphanumeric()
            && c != '/'
            && c != '_'
            && c != '-'
            && c != '.'
            && c != '*'
            && c != '?'
        {
            bail!("Invalid secret key: contains disallowed character '{}'", c);
        }
    }
    Ok(())
}

async fn cmd_get(
    db: &Database,
    key: &str,
    env_name: &str,
    output: Option<PathBuf>,
    json: bool,
    ttl: &str,
    verbose: bool,
) -> Result<()> {
    // Auto-install scheduled cleanup if not already installed
    ensure_schedule_installed(verbose);

    // Validate the key
    validate_secret_key(key)?;

    // Check if this is a wildcard pattern
    let is_pattern = key.contains('*') || key.contains('?');

    // Determine env file path (current directory), format: .ps.<env>.env
    let env_filename = format!(".ps.{}.env", env_name);
    let env_file_path = std::env::current_dir()
        .context("Failed to get current directory")?
        .join(&env_filename);
    let env_file_path_str = env_file_path.to_string_lossy().to_string();

    // Collect secrets (BTreeMap for deterministic ordering)
    let mut secrets: BTreeMap<String, String> = BTreeMap::new();

    if is_pattern {
        // Get matching keys
        let keys = pass::list_keys(key)?;
        if keys.is_empty() {
            bail!("No secrets match pattern: {}", key);
        }

        // Fetch all secrets
        for k in &keys {
            let secret = pass::get_secret(k)?;
            secrets.insert(k.clone(), secret);
        }
    } else {
        // Single key
        let secret = pass::get_secret(key)?;
        secrets.insert(key.to_string(), secret);
    }

    // Load existing .ps.env content and merge with new secrets
    let mut existing_vars: BTreeMap<String, String> = BTreeMap::new();
    if env_file_path.exists() {
        if let Ok(content) = fs::read_to_string(&env_file_path) {
            for line in content.lines() {
                if let Some((k, v)) = line.split_once('=') {
                    existing_vars.insert(k.to_string(), v.to_string());
                }
            }
        }
    }

    // Add/update with new secrets
    for (k, secret) in &secrets {
        let key_name = k.rsplit('/').next().unwrap_or(k);
        existing_vars.insert(key_name.to_string(), escape_env_value(secret));
    }

    // Write merged .ps.env file
    let mut env_content = String::new();
    for (key_name, value) in &existing_vars {
        writeln!(env_content, "{}={}", key_name, value)?;
    }
    write_secret_file(&env_file_path, &env_content)?;

    // Track the file for cleanup (only extends expiry, never shortens)
    let duration = humantime::parse_duration(ttl).context("Invalid TTL format")?;
    let expires_at = Utc::now() + Duration::from_std(duration)?;
    db.track_env_file_extend_expiry(&env_file_path_str, expires_at)
        .await?;

    if verbose {
        eprintln!(
            "Written: {} (expires {})",
            env_file_path.display(),
            expires_at.format("%Y-%m-%d %H:%M:%S UTC")
        );
    }

    // Handle output based on flags
    if let Some(output_path) = output {
        if is_pattern {
            // Output to directory
            if !output_path.exists() {
                fs::create_dir_all(&output_path)?;
            }
            for (k, secret) in &secrets {
                let filename = k.replace('/', "_");
                let file_path = output_path.join(&filename);
                write_secret_file(&file_path, secret)?;
                println!("Written: {}", file_path.display());
            }
        } else {
            // Single file
            let secret = secrets.values().next().unwrap();
            write_secret_file(&output_path, secret)?;
            println!("Written: {}", output_path.display());
        }
    } else if json {
        // Output as JSON
        let json_output = serde_json::to_string_pretty(&secrets)?;
        println!("{}", json_output);
    } else {
        // Output to stdout as KEY=value format (last path component)
        for (k, secret) in &secrets {
            let key_name = k.rsplit('/').next().unwrap_or(k);
            println!("{}={}", key_name, secret);
        }
    }

    Ok(())
}

/// Escape a value for .env file format
fn escape_env_value(value: &str) -> String {
    // If value contains newlines, quotes, or special chars, quote it
    if value.contains('\n')
        || value.contains('"')
        || value.contains('\'')
        || value.contains('=')
        || value.contains(' ')
        || value.contains('$')
        || value.contains('`')
    {
        format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""))
    } else {
        value.to_string()
    }
}

fn write_secret_file(path: &PathBuf, content: &str) -> Result<()> {
    fs::write(path, content).context("Failed to write secret file")?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .context("Failed to set file permissions")?;
    Ok(())
}

async fn cmd_copy_to(db: &Database, dest: PathBuf, env_name: &str, ttl: &str) -> Result<()> {
    // Get source .ps.<env>.env from current directory
    let env_filename = format!(".ps.{}.env", env_name);
    let source_path = std::env::current_dir()
        .context("Failed to get current directory")?
        .join(&env_filename);

    if !source_path.exists() {
        bail!("No {} file in current directory", env_filename);
    }

    // Read source content
    let source_content = fs::read_to_string(&source_path).context("Failed to read .ps.env")?;

    // Parse source into key-value pairs
    let mut vars: BTreeMap<String, String> = BTreeMap::new();
    for line in source_content.lines() {
        if let Some((k, v)) = line.split_once('=') {
            vars.insert(k.to_string(), v.to_string());
        }
    }

    // Determine destination file path
    let dest_file = if dest.is_dir() || dest.to_string_lossy().ends_with('/') {
        // Destination is a directory, create .ps.env inside it
        if !dest.exists() {
            fs::create_dir_all(&dest).context("Failed to create destination directory")?;
        }
        dest.join(".ps.env")
    } else {
        // Destination is a file path
        if let Some(parent) = dest.parent() {
            if !parent.exists() {
                fs::create_dir_all(parent).context("Failed to create parent directory")?;
            }
        }
        dest
    };

    // If destination exists, merge with existing content
    if dest_file.exists() {
        if let Ok(existing_content) = fs::read_to_string(&dest_file) {
            for line in existing_content.lines() {
                if let Some((k, v)) = line.split_once('=') {
                    // Only add if not already in source (source wins)
                    vars.entry(k.to_string()).or_insert_with(|| v.to_string());
                }
            }
        }
    }

    // Write merged content
    let mut content = String::new();
    for (k, v) in &vars {
        writeln!(content, "{}={}", k, v)?;
    }
    write_secret_file(&dest_file, &content)?;

    // Track the new file for cleanup
    let dest_path_str = dest_file.to_string_lossy().to_string();
    let duration = humantime::parse_duration(ttl).context("Invalid TTL format")?;
    let expires_at = Utc::now() + Duration::from_std(duration)?;
    db.track_env_file_extend_expiry(&dest_path_str, expires_at)
        .await?;

    println!(
        "Copied to: {} (expires {})",
        dest_file.display(),
        expires_at.format("%Y-%m-%d %H:%M:%S UTC")
    );

    Ok(())
}

async fn cmd_cleanup(db: &Database, force: bool) -> Result<()> {
    // Get env files to delete before cleanup
    let env_files = if force {
        db.get_all_env_file_paths().await?
    } else {
        db.get_expired_env_files().await?
    };

    // Delete env files
    let mut files_deleted = 0;
    for path in &env_files {
        if fs::remove_file(path).is_ok() {
            files_deleted += 1;
        }
    }

    // Cleanup records from DB
    let count = if force {
        db.cleanup_all_psenv().await?
    } else {
        db.cleanup_psenv_past_latest_expiry().await?
    };

    let mode = if force { "force" } else { "expired" };
    println!(
        "Cleaned up {} records ({}), deleted {} .ps.env files",
        count, mode, files_deleted
    );
    Ok(())
}

async fn cmd_list(db: &Database) -> Result<()> {
    let files = db.get_all_tracked_files().await?;

    if files.is_empty() {
        println!("No tracked .ps.env files");
        return Ok(());
    }

    println!("{:<6} {:<50} {:<25}", "ID", "Path", "Expires");
    println!("{}", "-".repeat(85));

    let now = Utc::now();
    for file in files {
        let status = if file.expires_at <= now {
            " [expired]"
        } else {
            ""
        };

        println!(
            "{:<6} {:<50} {}{}",
            file.id,
            file.env_file_path,
            file.expires_at.format("%Y-%m-%d %H:%M:%S UTC"),
            status
        );
    }

    Ok(())
}

fn cmd_schedule(action: ScheduleAction) -> Result<()> {
    let plist_name = "com.pass-scope.cleanup";
    let plist_path = dirs::home_dir()
        .context("Cannot find home directory")?
        .join("Library/LaunchAgents")
        .join(format!("{}.plist", plist_name));

    match action {
        ScheduleAction::Install => {
            // Find the pass-scope binary
            let binary_path = std::env::current_exe().context("Cannot find current executable")?;

            let plist_content = format!(
                r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{}</string>
    <key>ProgramArguments</key>
    <array>
        <string>{}</string>
        <string>cleanup</string>
    </array>
    <key>StartInterval</key>
    <integer>3600</integer>
    <key>RunAtLoad</key>
    <true/>
    <key>StandardOutPath</key>
    <string>/tmp/pass-scope-cleanup.log</string>
    <key>StandardErrorPath</key>
    <string>/tmp/pass-scope-cleanup.log</string>
</dict>
</plist>
"#,
                plist_name,
                binary_path.display()
            );

            // Ensure LaunchAgents directory exists
            if let Some(parent) = plist_path.parent() {
                fs::create_dir_all(parent)?;
            }

            fs::write(&plist_path, plist_content)?;
            println!("Created: {}", plist_path.display());

            // Load the job
            let status = std::process::Command::new("launchctl")
                .args(["load", "-w", &plist_path.to_string_lossy()])
                .status()?;

            if status.success() {
                println!("Scheduled cleanup job installed (runs every hour)");
            } else {
                bail!("Failed to load launchd job");
            }
        }

        ScheduleAction::Remove => {
            if !plist_path.exists() {
                println!("No scheduled job found");
                return Ok(());
            }

            // Unload the job
            let _ = std::process::Command::new("launchctl")
                .args(["unload", &plist_path.to_string_lossy()])
                .status();

            fs::remove_file(&plist_path)?;
            println!("Scheduled cleanup job removed");
        }

        ScheduleAction::Status => {
            let output = std::process::Command::new("launchctl")
                .args(["list", plist_name])
                .output()?;

            if output.status.success() {
                println!("Scheduled job is ACTIVE");
                let stdout = String::from_utf8_lossy(&output.stdout);
                if !stdout.trim().is_empty() {
                    println!("{}", stdout);
                }
            } else {
                println!("Scheduled job is NOT active");
                if plist_path.exists() {
                    println!("(plist exists but job not loaded)");
                }
            }
        }
    }

    Ok(())
}
