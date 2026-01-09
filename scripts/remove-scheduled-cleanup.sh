#!/bin/bash
# Remove pass-scope scheduled cleanup job (launchd)

set -e

PLIST_NAME="com.pass-scope.cleanup"
PLIST_PATH="$HOME/Library/LaunchAgents/$PLIST_NAME.plist"

if [ ! -f "$PLIST_PATH" ]; then
    echo "No scheduled job found at: $PLIST_PATH"
    exit 0
fi

# Unload the job (ignore errors if not loaded)
launchctl unload "$PLIST_PATH" 2>/dev/null || true

# Remove the plist file
rm -f "$PLIST_PATH"

echo "Scheduled cleanup job removed successfully!"
