#!/bin/bash
# Install pass-scope scheduled cleanup job (launchd)
# This script creates a launchd job that runs `pass-scope revoke --expired` every hour

set -e

PLIST_NAME="com.pass-scope.cleanup"
PLIST_DIR="$HOME/Library/LaunchAgents"
PLIST_PATH="$PLIST_DIR/$PLIST_NAME.plist"

# Find pass-scope binary
if command -v pass-scope &> /dev/null; then
    BINARY_PATH=$(which pass-scope)
elif [ -f "$HOME/.cargo/bin/pass-scope" ]; then
    BINARY_PATH="$HOME/.cargo/bin/pass-scope"
else
    echo "Error: pass-scope not found in PATH or ~/.cargo/bin"
    echo "Please install pass-scope first: cargo install --path ."
    exit 1
fi

echo "Using binary: $BINARY_PATH"

# Create LaunchAgents directory if needed
mkdir -p "$PLIST_DIR"

# Create plist file
cat > "$PLIST_PATH" << EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>$PLIST_NAME</string>
    <key>ProgramArguments</key>
    <array>
        <string>$BINARY_PATH</string>
        <string>revoke</string>
        <string>--expired</string>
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
EOF

echo "Created: $PLIST_PATH"

# Load the job
launchctl load -w "$PLIST_PATH"

echo "Scheduled cleanup job installed successfully!"
echo "  - Runs every hour"
echo "  - Logs to /tmp/pass-scope-cleanup.log"
echo ""
echo "To check status: launchctl list $PLIST_NAME"
echo "To remove: ./remove-scheduled-cleanup.sh"
