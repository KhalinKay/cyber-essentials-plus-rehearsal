#!/bin/sh
# Records the settings on this Mac that Cyber Essentials Plus looks at. Read-only.
# Usage: sudo ./get-mac-evidence.sh [folder]
# Anything it cannot read is left empty and shows up later as "Check", never as a pass.
set -u
folder="${1:-.}"
pref() { defaults read "$1" "$2" 2>/dev/null; }
person=$(stat -f %Su /dev/console 2>/dev/null)
name=$(scutil --get LocalHostName 2>/dev/null || hostname -s)
admin=""
if [ -n "$person" ] && [ "$person" != "root" ]; then
    case "$(dseditgroup -o checkmember -m "$person" admin 2>/dev/null)" in yes*) admin=true ;; no*) admin=false ;; esac
else
    person=""
fi
case "$(/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate 2>/dev/null)" in *enabled*) firewall=true ;; *disabled*) firewall=false ;; *) firewall="" ;; esac
case "$(spctl --status 2>/dev/null)" in *enabled*) gatekeeper=true ;; *disabled*) gatekeeper=false ;; *) gatekeeper="" ;; esac
updates=/Library/Preferences/com.apple.SoftwareUpdate
file="$folder/$name.mac.txt"
# One setting per line. A name could contain a line break, so those are removed.
line() { printf '%s=%s\n' "$1" "$(printf '%s' "$2" | tr -d '\r\n')"; }
{
    line name "$name"
    line collected "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    line version "$(sw_vers -productVersion)"
    line person "$person"
    line administrator "$admin"
    line guest "$(pref /Library/Preferences/com.apple.loginwindow GuestEnabled)"
    line firewall "$firewall"
    line gatekeeper "$gatekeeper"
    line autoCheck "$(pref $updates AutomaticCheckEnabled)"
    line autoInstall "$(pref $updates AutomaticallyInstallMacOSUpdates)"
    line autoCritical "$(pref $updates CriticalUpdateInstall)"
    line xprotect "$(pref /Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Info CFBundleShortVersionString)"
} > "$file" && echo "Saved $file"
