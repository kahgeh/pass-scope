use anyhow::{bail, Context, Result};
use std::process::{Command, Stdio};

/// Validate key/pattern for safety (defense in depth)
fn validate_key(key: &str) -> Result<()> {
    if key.contains("..") {
        bail!("Invalid key: path traversal detected");
    }
    if key.starts_with('/') {
        bail!("Invalid key: absolute paths not allowed");
    }
    if key.starts_with('-') {
        bail!("Invalid key: cannot start with dash");
    }
    Ok(())
}

/// Get a secret from pass password store
pub fn get_secret(key: &str) -> Result<String> {
    validate_key(key)?;
    // Use inherited stdin so pinentry can prompt for passphrase
    // Capture stdout for the secret, let stderr go to terminal for GPG messages
    let output = Command::new("pass")
        .args(["show", key])
        .stdin(Stdio::inherit())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .output()
        .context("Failed to execute pass command")?;

    if !output.status.success() {
        bail!("pass show failed for key: {}", key);
    }

    let secret = String::from_utf8(output.stdout).context("Invalid UTF-8 in secret")?;

    Ok(secret.trim_end().to_string())
}

/// List all keys in pass that match a pattern using `pass find`
pub fn list_keys(pattern: &str) -> Result<Vec<String>> {
    validate_key(pattern)?;

    // Use `pass find` which searches for matching entry names
    // Convert glob pattern to search term (remove wildcards for find)
    let search_term = pattern
        .trim_start_matches("**/")
        .trim_end_matches("/*")
        .trim_end_matches('*')
        .trim_end_matches('/');

    let output = Command::new("pass")
        .args(["find", search_term])
        .env("NO_COLOR", "1") // Disable colors if supported
        .output()
        .context("Failed to execute pass find command")?;

    // pass find returns non-zero if no matches, but we still get output
    let output_str = String::from_utf8(output.stdout).context("Invalid UTF-8 in pass output")?;

    // Parse the tree output from pass find
    let keys = parse_pass_tree(&output_str);

    // Filter by the original glob pattern for exact matching
    let glob_pattern = glob::Pattern::new(pattern).context("Invalid glob pattern")?;

    let matched: Vec<String> = keys
        .into_iter()
        .filter(|k| glob_pattern.matches(k))
        .collect();

    Ok(matched)
}

/// Strip ANSI color codes from a string
fn strip_ansi(s: &str) -> String {
    let mut result = String::new();
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            // Skip until 'm'
            while let Some(&next) = chars.peek() {
                chars.next();
                if next == 'm' {
                    break;
                }
            }
        } else {
            result.push(c);
        }
    }
    result
}

/// Parse the tree output from `pass find` into a list of key paths
fn parse_pass_tree(output: &str) -> Vec<String> {
    let mut keys = Vec::new();
    let mut path_stack: Vec<String> = Vec::new();

    let lines: Vec<String> = output.lines().map(strip_ansi).collect();

    for (i, clean_line) in lines.iter().enumerate() {
        // Skip empty lines and header lines
        if clean_line.is_empty() || clean_line.starts_with("Search Terms:") {
            continue;
        }

        // Count depth by leading spaces (each level = 4 spaces)
        let depth = clean_line.chars().take_while(|c| *c == ' ').count() / 4;

        // Extract the actual name (remove tree characters and trim)
        let name = extract_name(clean_line);
        if name.is_empty() {
            continue;
        }

        // Adjust path stack to current depth
        while path_stack.len() > depth {
            path_stack.pop();
        }

        // Check if this is a directory by looking at the next line's depth
        let is_directory = lines.get(i + 1).is_some_and(|next| {
            if next.is_empty() || next.starts_with("Search Terms:") {
                false
            } else {
                let next_depth = next.chars().take_while(|c| *c == ' ').count() / 4;
                next_depth > depth
            }
        });

        if is_directory {
            path_stack.push(name);
        } else {
            // This is a password entry
            let full_path = if path_stack.is_empty() {
                name
            } else {
                format!("{}/{}", path_stack.join("/"), name)
            };
            keys.push(full_path);
        }
    }

    keys
}

/// Extract the actual name from a tree line (remove tree drawing chars)
fn extract_name(line: &str) -> String {
    // Skip leading spaces, then skip tree chars (└──, ├──, │), then get the name
    line.trim_start()
        .trim_start_matches(['└', '├', '│', '─', ' '])
        .trim()
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_pass_tree() {
        let output =
            "Search Terms: tokens\n└── api\n    └── tokens\n        ├── KEY1\n        └── KEY2\n";
        let keys = parse_pass_tree(output);
        assert_eq!(keys, vec!["api/tokens/KEY1", "api/tokens/KEY2"]);
    }

    #[test]
    fn test_extract_name() {
        assert_eq!(extract_name("└── api"), "api");
        assert_eq!(extract_name("    └── tokens"), "tokens");
        assert_eq!(extract_name("        ├── KEY1"), "KEY1");
    }
}
