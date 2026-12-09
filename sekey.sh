#!/bin/sh
set -eu
umask 077
export PATH=/usr/bin:/bin:/usr/sbin:/sbin LC_ALL=C

PROGRAM=${0##*/}
VERSION=0.2.0
SYSTEM_PROVIDER=/usr/lib/ssh-keychain.dylib
P384_PROVIDER=
SC_AUTH=/usr/sbin/sc_auth
SSH_ADD=/usr/bin/ssh-add
SSH_KEYGEN=/usr/bin/ssh-keygen

# ssh-add invokes this script as askpass. The selection contains public hashes only.
if [ -n "$P384_PROVIDER" ] && [ -n "${SEKEY_SELECTION:-}" ] &&
	[ "${SSH_ASKPASS:-}" = "$0" ] && [ "${SSH_ASKPASS_REQUIRE:-}" = force ]; then
	printf '%s\n' "$SEKEY_SELECTION"
	exit 0
fi

usage() {
	cat <<EOF
Usage: $PROGRAM OPTION

Manage non-exportable SSH keypairs on macOS.

Options:
  -h, --help                    Show this help
      --version                 Show program version
  -l, --list-keys               List non-exportable SSH keypairs
  -c, --generate-keypair LABEL${P384_PROVIDER:+ [--p384]}
                                Generate a Touch ID-protected keypair (default: P-256)
  -d, --delete-keypair HASH     Delete a keypair after confirmation
  -e, --export-key HASH         Export and print a public key
  -a, --add-to-agent            Add all SSH-compatible keypairs to ssh-agent

HASH is the 40-character public key hash shown by --list-keys.

Requires macOS 26 or newer. Do not run with sudo.

Version:
  $PROGRAM $VERSION
EOF
}

fail() {
	printf '%s: %s\n' "$PROGRAM" "$*" >&2
	exit 1
}

usage_error() {
	printf '%s: %s\n' "$PROGRAM" "$*" >&2
	printf "Try '%s --help' for more information.\n" "$PROGRAM" >&2
	exit 2
}

preflight() {
	[ "$(uname -s)" = Darwin ] || fail 'this operation requires macOS'
	macos_version=$(sw_vers -productVersion) || fail 'could not determine the macOS version'
	[ "${macos_version%%.*}" -ge 26 ] ||
		fail "macOS 26 or newer is required (found $macos_version)"
	user_id=$(id -u) || fail 'could not determine user ID'
	if [ "$user_id" -eq 0 ] || [ -n "${SUDO_USER:-}${SUDO_UID:-}" ]; then
		fail 'do not run this script as root or with sudo'
	fi
	[ -x "$SC_AUTH" ] || fail "required Apple command not found: $SC_AUTH"
}

require_p384_provider() {
	[ -f "$P384_PROVIDER" ] && [ -r "$P384_PROVIDER" ] && [ ! -L "$P384_PROVIDER" ] ||
		fail "P-384 requires sekey provider at $P384_PROVIDER"
}

validate_hash() {
	HASH=$1
	case $HASH in
		'' | *[!0123456789abcdefABCDEF]*)
			usage_error 'HASH must contain exactly 40 hexadecimal characters' ;;
	esac
	[ "${#HASH}" -eq 40 ] || usage_error 'HASH must contain exactly 40 hexadecimal characters'
	HASH=$(printf '%s' "$HASH" | tr '[:lower:]' '[:upper:]')
}

capture_identities() {
	preflight
	TEMP_DIR=$(mktemp -d /tmp/sekey.XXXXXXXX) || fail 'could not create a temporary directory'
	trap 'rm -rf "$TEMP_DIR"' EXIT
	trap 'exit 129' HUP
	trap 'exit 130' INT
	trap 'exit 143' TERM
	"$SC_AUTH" list-ctk-identities > "$TEMP_DIR/all" || fail 'could not list SSH keypairs'
	# Reject ambiguous hashes even when the other row is an exportable key.
	awk -v p384="$P384_PROVIDER" -v target="${1:-}" '
		length($2) == 40 && $2 ~ /^[[:xdigit:]]+$/ {
			h = toupper($2)
			seen[h]++
			if (target != "" && ("x" h) != ("x" target)) next
			if ($1 != "p-256-ne" && !(p384 != "" && $1 == "p-384-ne")) next
			$2 = h
			order[++n] = h
			row[h] = $0
		}
		END { for (i = 1; i <= n; i++) if (seen[order[i]] == 1) print row[order[i]] }
	' "$TEMP_DIR/all" > "$TEMP_DIR/identities"
	if [ -n "${1:-}" ] && [ ! -s "$TEMP_DIR/identities" ]; then
		fail "no unique non-exportable keypair found for hash $1"
	fi
	: > "$TEMP_DIR/identity-map"
	: > "$TEMP_DIR/p384.pub"
	if grep -q '^p-384-ne ' "$TEMP_DIR/identities"; then
		require_p384_provider
		map_p384
	fi
	if grep -q '^p-256-ne ' "$TEMP_DIR/identities"; then
		map_p256
	fi
}

map_p256() {
	"$SC_AUTH" list-ctk-identities -t ssh > "$TEMP_DIR/ssh-identities" || fail 'could not list SSH fingerprints'
	awk '
		$1 != "p-256-ne" { next }
		{
			value = ""
			for (field = 3; field <= NF; field++) value = value SUBSEP $field
		}
		FILENAME == ARGV[1] {
			count[value]++
			hash[value] = toupper($2)
			next
		}
		$2 ~ /^SHA256:/ { matches[value]++; seen[$2]++; fp[value] = $2 }
		END {
			for (v in hash)
				if (count[v] == 1 && matches[v] == 1 && seen[fp[v]] == 1) print hash[v], fp[v]
		}
	' "$TEMP_DIR/all" "$TEMP_DIR/ssh-identities" >> "$TEMP_DIR/identity-map"
}

map_p384() {
	"$SC_AUTH" list-ctk-identities -t sha256 > "$TEMP_DIR/sha256" || fail 'could not list public key hashes'
	SSH_ASKPASS_REQUIRE=force SSH_ASKPASS=/usr/bin/false \
		"$SSH_KEYGEN" -D "$P384_PROVIDER" > "$TEMP_DIR/provider" || fail 'could not load P-384 provider'
	# The provider labels each point with both sc_auth identifiers. Only the
	# script decides which keys are eligible. Never match by name or row order.
	awk '
		FILENAME == ARGV[1] { if ($1 == "p-384-ne") ids[$2] = 1; next }
		FILENAME == ARGV[2] { count[$2]++; if ($1 == "p-384-ne") allowed[$2] = 1; next }
		{
			if ($1 != "ecdsa-sha2-nistp384" || NF != 3 || split($3, a, ":") != 3 ||
			    a[1] != "sekey" || length(a[2]) != 40 || a[2] !~ /^[0-9A-F]+$/ ||
			    length(a[3]) != 44 || a[3] !~ /^[A-Za-z0-9+\/]+=$/) exit 1
			copies[a[2]]++
			points[a[3]]++
			if (ids[a[2]] && allowed[a[3]] && count[a[3]] == 1) {
				key[a[2]] = $0
				digest[a[2]] = a[3]
			}
		}
		END { for (h in key) if (copies[h] == 1 && points[digest[h]] == 1) print key[h] }
	' "$TEMP_DIR/identities" "$TEMP_DIR/sha256" "$TEMP_DIR/provider" > "$TEMP_DIR/p384.pub" ||
		fail 'invalid P-384 provider output'
	[ -s "$TEMP_DIR/p384.pub" ] || return 0
	sort -o "$TEMP_DIR/p384.pub" "$TEMP_DIR/p384.pub"
	"$SSH_KEYGEN" -E sha256 -lf "$TEMP_DIR/p384.pub" > "$TEMP_DIR/p384-fp" || fail 'invalid P-384 public key'
	awk '{ split($3, a, ":"); print a[2], $2 }' "$TEMP_DIR/p384-fp" >> "$TEMP_DIR/identity-map"
}

print_keys() {
	awk -v agent="${1:-}" '
		FILENAME == ARGV[1] { fp[$1] = $2; next }
		FILENAME == ARGV[2] { loaded[$2] = 1; next }
		{
			if (agent && !(fp[$2] in loaded)) next
			if (found++) print ""
			print "Hash: " $2
			print "Label: " $4
			print "Fingerprint: " (fp[$2] != "" ? fp[$2] : "unavailable")
		}
		END {
			if (!found) print (agent ? "No SSH-compatible keypairs found." : "No SSH keypairs found.")
		}
	' "$TEMP_DIR/identity-map" "${1:-/dev/null}" "$TEMP_DIR/identities"
}

generate_keypair() {
	LABEL=$1
	case $LABEL in
		'') usage_error 'LABEL must not be empty' ;;
		-*) usage_error 'LABEL must not begin with a hyphen' ;;
	esac
	preflight
	key_type=p-256-ne
	if [ "${2:-}" = --p384 ]; then
		require_p384_provider
		key_type=p-384-ne
	fi
	"$SC_AUTH" create-ctk-identity -l "$LABEL" -k "$key_type" -t bio
}

delete_keypair() {
	validate_hash "$1"
	capture_identities "$HASH"
	printf 'Keypair to delete permanently:\n' >&2
	print_keys >&2
	if ! printf "Type 'delete' to continue: " >/dev/tty 2>/dev/null; then
		fail 'deletion requires an interactive terminal'
	fi
	IFS= read -r confirmation </dev/tty || fail 'could not read confirmation from the terminal'
	if [ "$confirmation" != delete ]; then
		printf 'Deletion cancelled.\n' >&2
		return 0
	fi
	"$SC_AUTH" delete-ctk-identity -h "$HASH" || fail "could not delete keypair $HASH"
	printf 'Deleted keypair %s.\n' "$HASH" >&2
	printf 'If it was loaded in ssh-agent, its stale entry may remain until the agent is refreshed.\n' >&2
}

export_key() {
	validate_hash "$1"
	capture_identities "$HASH"
	if grep -q '^p-384-ne ' "$TEMP_DIR/identities"; then
		[ -s "$TEMP_DIR/p384.pub" ] || fail "provider did not export identity $HASH"
		awk '{ print $1, $2, "ssh:" }' "$TEMP_DIR/p384.pub"
		return
	fi

	# Ask Apple for just this identity, so older versions cannot overwrite a
	# previous id_ecdsa_sk_rk. Verify the fingerprint before printing anything.
	fp=$(awk -v h="$HASH" '("x" $1) == ("x" h) { print $2 }' "$TEMP_DIR/identity-map")
	[ -n "$fp" ] || fail "could not map identity $HASH to an SSH fingerprint"
	mkdir "$TEMP_DIR/export"
	(
		cd "$TEMP_DIR/export" || exit 1
		KEYCHAIN_CERTIFICATES=$HASH SSH_ASKPASS_REQUIRE=force SSH_ASKPASS=/usr/bin/true \
			"$SSH_KEYGEN" -K -w "$SYSTEM_PROVIDER" -N '' </dev/null >/dev/null
	) || fail "could not export identity $HASH"
	set -- "$TEMP_DIR/export"/*.pub
	[ "$#" -eq 1 ] && [ -s "$1" ] || fail "expected one public key for $HASH"
	actual=$("$SSH_KEYGEN" -E sha256 -lf "$1") || fail 'invalid SSH public key'
	case $actual in
		"256 $fp "*) ;;
		*) fail "provider did not export identity $HASH" ;;
	esac
	awk 'END { if (NR != 1 || $1 != "sk-ecdsa-sha2-nistp256@openssh.com") exit 1; print $1, $2, "ssh:" }' "$1" ||
		fail 'invalid P-256 export'
}

agent_keys() {
	if ! "$SSH_ADD" -E sha256 "$1" > "$2"; then
		[ "$(cat "$2")" = 'The agent has no identities.' ] || fail 'could not list ssh-agent identities'
		: > "$2"
	fi
}

selection() {
	awk -F: 'NF != 3 || length($3) != 44 { exit 1 }
	    { printf "%s%s", (NR == 1 ? "" : ";"), $3 }' "$1" || fail 'invalid P-384 selection'
}

register_p384() {
	SEKEY_SELECTION="sekey:$1." SSH_ASKPASS_REQUIRE=force SSH_ASKPASS="$askpass" \
		"$SSH_ADD" -q -s "$P384_PROVIDER" || return 1
	agent_keys -L "$TEMP_DIR/agent"
	if ! awk 'FILENAME == ARGV[1] { loaded[$0] = 1; next } !($0 in loaded) { exit 1 }' \
	    "$TEMP_DIR/agent" "$2"; then
		"$SSH_ADD" -q -e "$P384_PROVIDER" || fail 'could not undo partial P-384 registration'
		return 1
	fi
}

refresh_p384() {
	agent_keys -L "$TEMP_DIR/agent"
	# A key already present under a different comment is not ours to replace.
	awk 'FILENAME == ARGV[1] { loaded[$2] = $0; next }
	    !($2 in loaded) || loaded[$2] == $0' "$TEMP_DIR/agent" "$TEMP_DIR/p384.pub" > "$TEMP_DIR/wanted"
	# Even a deleted identity can remain in the agent. Bind its label to the
	# 97-byte public point, and only ever unload by the fixed provider path.
	awk '$1 == "ecdsa-sha2-nistp384" && NF == 3 && split($3, a, ":") == 3 &&
	    a[1] == "sekey" && length(a[2]) == 40 && a[2] ~ /^[0-9A-F]+$/ && length(a[3]) == 44' \
		"$TEMP_DIR/agent" > "$TEMP_DIR/candidates"
	sort -o "$TEMP_DIR/candidates" "$TEMP_DIR/candidates"
	cmp -s "$TEMP_DIR/candidates" "$TEMP_DIR/wanted" && return 0
	while read -r type blob label; do
		printf '%s\n' "$blob" | openssl base64 -d > "$TEMP_DIR/blob"
		tail -c 97 "$TEMP_DIR/blob" > "$TEMP_DIR/point"
		openssl dgst -sha256 -binary "$TEMP_DIR/point" > "$TEMP_DIR/digest"
		digest=$(openssl base64 < "$TEMP_DIR/digest")
		[ "${label##*:}" = "$digest" ] || continue
		printf '%s %s %s\n' "$type" "$blob" "$label"
	done < "$TEMP_DIR/candidates" > "$TEMP_DIR/previous"
	cmp -s "$TEMP_DIR/previous" "$TEMP_DIR/wanted" && return 0
	require_p384_provider
	askpass=$(realpath "$0") || fail 'cannot locate sekey.sh for ssh-add'
	[ -x "$askpass" ] || fail 'sekey.sh must be executable'
	# Only full public keys still eligible for this provider may be restored.
	comm -12 "$TEMP_DIR/previous" "$TEMP_DIR/wanted" > "$TEMP_DIR/restore"
	want=$(selection "$TEMP_DIR/wanted")
	old=$(selection "$TEMP_DIR/restore")
	[ "${#want}" -le 1016 ] || fail 'P-384 selection exceeds the 22-key ssh-add limit'
	if [ -s "$TEMP_DIR/previous" ]; then
		"$SSH_ADD" -q -e "$P384_PROVIDER" || fail 'could not unload P-384 provider'
	fi
	if [ -n "$want" ] && ! register_p384 "$want" "$TEMP_DIR/wanted"; then
		if [ -n "$old" ]; then
			register_p384 "$old" "$TEMP_DIR/restore" || fail 'P-384 registration and restoration both failed'
		fi
		fail 'could not register P-384 keys'
	fi
}

add_to_agent() {
	capture_identities
	if [ -n "$P384_PROVIDER" ]; then refresh_p384; fi
	agent_keys -l "$TEMP_DIR/loaded"
	awk '
		FILENAME == ARGV[1] { fp[$1] = $2; next }
		FILENAME == ARGV[2] { loaded[$2] = 1; next }
		$1 == "p-256-ne" && ($2 in fp) && !(fp[$2] in loaded) { print $2 }
	' "$TEMP_DIR/identity-map" "$TEMP_DIR/loaded" "$TEMP_DIR/identities" > "$TEMP_DIR/p256"
	if [ -s "$TEMP_DIR/p256" ]; then
		certificates=$(paste -sd ';' "$TEMP_DIR/p256")
		[ -n "$certificates" ] || fail 'empty P-256 selection'
		KEYCHAIN_CERTIFICATES=$certificates \
			SSH_ASKPASS_REQUIRE=force SSH_ASKPASS=/usr/bin/true \
			"$SSH_ADD" -q -K -S "$SYSTEM_PROVIDER" || fail 'could not register P-256 keys'
		agent_keys -l "$TEMP_DIR/loaded"
		awk 'FILENAME == ARGV[1] { fp[$1] = $2; next }
		    FILENAME == ARGV[2] { loaded[$2] = 1; next }
		    !(fp[$1] in loaded) { exit 1 }' "$TEMP_DIR/identity-map" "$TEMP_DIR/loaded" "$TEMP_DIR/p256" ||
			fail 'ssh-agent did not load the selected P-256 keys'
	fi
	printf 'SSH-compatible keypairs available to ssh-agent:\n'
	print_keys "$TEMP_DIR/loaded"
}

OPTION=${1:---help}
if [ "$#" -gt 0 ]; then shift; fi
case $OPTION in
	-h | --help)
		[ "$#" -eq 0 ] || usage_error 'help does not accept arguments'
		usage ;;
	--version)
		[ "$#" -eq 0 ] || usage_error 'version does not accept arguments'
		printf '%s %s\n' "$PROGRAM" "$VERSION" ;;
	-l | --list-keys)
		[ "$#" -eq 0 ] || usage_error 'list-keys does not accept arguments'
		capture_identities
		print_keys ;;
	-c | --generate-keypair)
		if [ "${2:-}" = --p384 ] && [ -z "$P384_PROVIDER" ]; then usage_error 'unknown option: --p384'; fi
		[ "$#" -eq 1 ] || { [ "$#" -eq 2 ] && [ "$2" = --p384 ]; } ||
			usage_error "generate-keypair requires LABEL${P384_PROVIDER:+ [--p384]}"
		generate_keypair "$@" ;;
	-d | --delete-keypair)
		[ "$#" -eq 1 ] || usage_error 'delete-keypair requires exactly one HASH'
		delete_keypair "$1" ;;
	-e | --export-key)
		[ "$#" -eq 1 ] || usage_error 'export-key requires exactly one HASH'
		export_key "$1" ;;
	-a | --add-to-agent)
		[ "$#" -eq 0 ] || usage_error 'add-to-agent does not accept arguments'
		add_to_agent ;;
	*) usage_error "unknown option: $OPTION" ;;
esac
