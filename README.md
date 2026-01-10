# pass-scope

A CLI tool for retrieving secrets from [pass](https://www.passwordstore.org/) (the standard Unix password manager) with automatic cleanup of environment files.

## Features

- **Environment-scoped secrets**: Separate `.ps.<env>.env` files for different environments (local, prod, staging, etc.)
- **Auto-cleanup**: Secrets are automatically deleted after a configurable TTL (default: 8 hours)
- **Scheduled cleanup**: Hourly launchd job on macOS ensures expired files are removed
- **Merge support**: Adding new secrets merges with existing ones in the same env file
- **Latest expiry wins**: Adding a key with a shorter TTL won't shorten the file's lifetime
- **Wildcard patterns**: Fetch multiple secrets matching a glob pattern

## Installation

```bash
cargo install --path .
```

## Usage

### Get secrets

```bash
# Get a single secret (saves to .ps.local.env)
pass-scope get api/tokens/GROQ_API_KEY

# Get secrets for production (saves to .ps.prod.env)
pass-scope get api/tokens/GROQ_API_KEY --env prod

# Get multiple secrets with wildcard
pass-scope get "api/tokens/*"

# Custom TTL (default is 8h)
pass-scope get api/key --ttl 2h

# Output as JSON instead of KEY=value
pass-scope get "api/tokens/*" --json

# Also write to a specific file or directory
pass-scope get "api/*" -o /tmp/secrets/
```

### Copy env file to another location

```bash
# Copy .ps.local.env to a directory
pass-scope copy-to /tmp/myproject/

# Copy .ps.prod.env to another location
pass-scope copy-to /tmp/deploy/ --env prod
```

### Manage tracked files

```bash
# List all tracked .ps.env files with expiry times
pass-scope list

# Clean up expired files
pass-scope cleanup

# Force cleanup all tracked files
pass-scope cleanup --force
```

### Scheduled cleanup

```bash
# Check if scheduled cleanup is active
pass-scope schedule status

# Manually install/remove the launchd job
pass-scope schedule install
pass-scope schedule remove
```

## File format

Secrets are saved in `.ps.<env>.env` format:

```
API_KEY=secret_value
DATABASE_URL=postgres://...
```

Files are created with mode 600 (owner read/write only).

## Cleanup policy

- Each `.ps.<env>.env` file is tracked in a local TursoDB database
- The file's expiry is set to the **latest** expiry of any key added to it
- Adding a key with `--ttl 1h` won't shorten the file's lifetime if a previous key had `--ttl 8h`
- A launchd job runs hourly to delete expired files (auto-installed on first use)

## Requirements

- [pass](https://www.passwordstore.org/) password manager
- GPG configured for pass
- macOS (for launchd scheduled cleanup)

## License

MIT
