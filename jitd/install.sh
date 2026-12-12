#!/usr/bin/env bash
# Install or upgrade jitd as a systemd service on a Linux host (path B of
# jitd/README.md).
#
# First install:
#   curl -fsSL https://raw.githubusercontent.com/th3wingman/tailscale-jit/main/jitd/install.sh \
#     | sudo bash
#   On first start jitd prints a Tailscale login URL: open it, approve the
#   machine, then tag it tag:jit in the admin console.
#
# The script never handles credentials. It creates /etc/jitd/env from a
# template (only if missing); put the Tailscale API OAuth client there
# (README step 4). jitd re-reads it on use, so no restart is needed.
#
# Upgrade (keeps the unit, state, database and env file):
#   curl -fsSL .../jitd/install.sh | sudo bash
#   From a fork's release:
#   curl -fsSL .../jitd/install.sh \
#     | sudo JITD_REPO=you/tailscale-jit JITD_VERSION=v0.8.1-x.1 bash
#   Before swapping the binary it backs up jit.db to jit-upgrade-backup.db
#   (online with sqlite3, else by stopping jitd and copying it) and keeps the
#   old binary as jitd.prev. It refuses a jitd.service that runs another
#   binary or state directory than the ones below, rather than install a
#   second jitd beside it.
#
# Environment:
#   JITD_ADMINS    -admins value. Default on first install: group:jit-admins
#                  (the group from README step 1). Later runs keep the unit
#                  as it is unless this is set, which rewrites it.
#   JITD_VERSION   release tag, e.g. v0.8.0. Default: latest.
#   JITD_REPO      GitHub repo with the releases. Default: atoonk/tailscale-jit.
#   JITD_FLAGS     extra jitd flags, e.g. "-https" or "-extra-hosts jit.corp".
#                  Applied when the unit is written (first install, or with
#                  JITD_ADMINS set).
set -euo pipefail

# Everything runs from main, called on the last line, so a truncated
# download from curl | bash runs nothing.
main() {
	local repo="${JITD_REPO:-atoonk/tailscale-jit}"
	local version="${JITD_VERSION:-latest}"
	local admins="${JITD_ADMINS:-}"
	local extra="${JITD_FLAGS:-}"
	local bin=/usr/local/bin/jitd
	local unit=/etc/systemd/system/jitd.service
	local state=/var/lib/jitd
	local etc=/etc/jitd

	[ "$(id -u)" -eq 0 ] || die "run as root (pipe to 'sudo bash')"
	command -v systemctl >/dev/null || die "systemd is required"
	command -v curl >/dev/null || die "curl is required"
	command -v sha256sum >/dev/null || die "sha256sum is required"

	local arch
	case "$(uname -m)" in
	x86_64 | amd64) arch=amd64 ;;
	aarch64 | arm64) arch=arm64 ;;
	*) die "unsupported architecture $(uname -m); jitd ships linux amd64 and arm64" ;;
	esac

	check_unit "$bin" "$state"

	local first=1
	[ -d "$state/tsnet-state" ] && first=0
	if [ ! -f "$unit" ] && [ -z "$admins" ]; then
		admins=group:jit-admins
	fi

	local base
	if [ "$version" = latest ]; then
		base="https://github.com/$repo/releases/latest/download"
	else
		base="https://github.com/$repo/releases/download/$version"
	fi
	local file="jitd-linux-$arch"
	local tmp
	tmp="$(mktemp -d)"
	# Expanded now: tmp is local to main, gone when the EXIT trap runs.
	trap "rm -rf '$tmp'" EXIT

	log "downloading $file ($version) from $repo"
	curl -fsSL -o "$tmp/$file" "$base/$file"
	curl -fsSL -o "$tmp/SHA256SUMS" "$base/SHA256SUMS"
	(cd "$tmp" && grep " $file\$" SHA256SUMS | sha256sum -c --status -) ||
		die "checksum mismatch for $file; not installing"
	log "checksum OK"
	chmod 755 "$tmp/$file"

	if ! id jitd >/dev/null 2>&1; then
		log "creating system user jitd"
		useradd --system --home-dir "$state" --create-home --shell /usr/sbin/nologin jitd
	fi
	install -d -o jitd -g jitd -m 700 "$state"
	install -d -o jitd -m 700 "$etc"

	if [ ! -f "$etc/env" ]; then
		log "creating $etc/env (template; fill in the Tailscale API credential)"
		(umask 077; cat >"$etc/env" <<'EOF'
# jitd credentials, one KEY=VALUE per line. jitd re-reads this file on use,
# so no restart is needed after editing. Values set here win over the
# Integrations pages in the UI. See jitd/README.md step 4 and later.
#
# Tailscale API OAuth client (Settings -> Trust credentials -> OAuth), scopes:
# Devices/Posture attributes: Write, Devices/Core: Read, Policy file: Read.
# Required for group: admins, which are resolved through the API.
#TS_OAUTH_CLIENT_ID=
#TS_OAUTH_CLIENT_SECRET=tskey-client-...

# Slack (optional; needs a restart)
#SLACK_BOT_TOKEN=xoxb-...
#SLACK_APP_TOKEN=xapp-...
#SLACK_ALLOWED_DOMAINS=example.com
EOF
		)
		chown jitd "$etc/env"
	fi

	local running=0
	systemctl is-active --quiet jitd && running=1
	local upgraded=0 old_version="" new_version
	new_version="$(binary_version "$tmp/$file")"
	if [ -x "$bin" ] && ! cmp -s "$bin" "$tmp/$file"; then
		upgraded=1
		old_version="$(binary_version "$bin")"
		log "upgrading jitd $old_version -> $new_version"
		# The database upgrade is one-way, so no backup, no new binary.
		if [ -f "$state/jit.db" ]; then
			backup_db "$state"
		fi
		# Keep what was serving, for a one-command rollback (README: Going back).
		cp -a "$bin" "$bin.prev"
		log "previous binary kept at $bin.prev"
	elif [ -x "$bin" ]; then
		log "jitd $new_version is already installed; restarting it"
	else
		log "installing jitd $new_version"
	fi
	install -m 755 "$tmp/$file" "$bin"

	if [ -n "$admins" ]; then
		case "$admins" in *[[:space:]\"\'\\]*) die "JITD_ADMINS must not contain spaces or quotes" ;; esac
		log "writing $unit (admins: $admins)"
		cat >"$unit" <<EOF
# Written by jitd/install.sh. Re-run it with JITD_ADMINS=... to change admins.
[Unit]
Description=jitd: just-in-time access for Tailscale
After=network-online.target
Wants=network-online.target

[Service]
User=jitd
WorkingDirectory=$state
ExecStart=$bin -admins $admins -env-file $etc/env $extra
Restart=on-failure
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=$state
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
EOF
	fi

	systemctl daemon-reload
	systemctl reset-failed jitd 2>/dev/null || true
	systemctl enable jitd >/dev/null 2>&1
	local since
	since="$(date '+%Y-%m-%d %H:%M:%S')"
	if [ "$running" -eq 1 ]; then
		log "restarting jitd"
		systemctl restart jitd
	else
		log "starting jitd"
		systemctl start jitd
	fi

	# A new node without an auth key blocks until someone opens the login
	# URL, so allow time for that.
	log "waiting for jitd to serve (up to 10 minutes)"
	local i url="" login="" shown="" out
	for i in $(seq 1 600); do
		out="$(journalctl -u jitd --since "$since" -o cat --no-pager 2>/dev/null)"
		url="$(sed -n 's/.*msg=serving url=\([^ ]*\).*/\1/p' <<<"$out" | tail -1)"
		[ -n "$url" ] && break
		login="$(grep -o 'https://login\.tailscale\.com/a/[A-Za-z0-9]*' <<<"$out" | tail -1 || true)"
		if [ -n "$login" ] && [ "$login" != "$shown" ]; then
			log "open this URL to add jitd to your tailnet, then tag the machine tag:jit:"
			printf '\n    %s\n\n' "$login" >&2
			shown="$login"
		fi
		if ! systemctl is-active --quiet jitd && [ "$i" -gt 5 ]; then
			break
		fi
		sleep 1
	done

	if [ -n "$url" ]; then
		log "jitd is serving at $url"
		if [ "$first" -eq 1 ]; then
			[ -n "$shown" ] && log "if you haven't yet: tag the machine tag:jit in the admin console, or nobody can reach it"
		fi
		if ! grep -qs '^TS_OAUTH_CLIENT_SECRET=.\|^TS_API_KEY=.\|^TS_ID_TOKEN=.' "$etc/env"; then
			log "next: put the Tailscale API OAuth client in $etc/env (README step 4); no restart needed"
			[ -n "$admins" ] && [[ "$admins" != *@* ]] && log "  until then, group: admins can't be resolved and nobody is an admin"
		fi
		return 0
	fi

	journalctl -u jitd --since "$since" -o cat --no-pager | tail -20 >&2
	if [ "$upgraded" -eq 1 ]; then
		log "to go back to $old_version:"
		printf '    sudo install -m 755 %s.prev %s && sudo systemctl reset-failed jitd; sudo systemctl restart jitd\n' "$bin" "$bin" >&2
		log "if it then says the database was written by a newer jitd, restore $state/jit-upgrade-backup.db (README: Going back)"
	fi
	die "jitd did not report serving; check: journalctl -u jitd"
}

# check_unit refuses an existing jitd.service whose binary or working
# directory is not the one this script manages: upgrading would install a
# second jitd beside it and restart the first one unchanged.
check_unit() {
	local bin="$1" state="$2"
	[ "$(systemctl show -p LoadState --value jitd 2>/dev/null)" = loaded ] || return 0
	local exec wd
	exec="$(systemctl show -p ExecStart --value jitd | sed -n 's/.*path=\([^ ;]*\).*/\1/p')"
	wd="$(systemctl show -p WorkingDirectory --value jitd)"
	if [ -n "$exec" ] && [ "$exec" != "$bin" ]; then
		die "jitd.service runs $exec, not $bin; upgrade it by hand (README: Upgrading) or point the unit at $bin"
	fi
	if [ -n "$wd" ] && [ "$wd" != "$state" ]; then
		die "jitd.service works in $wd, not $state; upgrade it by hand (README: Upgrading)"
	fi
}

# backup_db copies jit.db to jit-upgrade-backup.db: online with sqlite3, or
# else with jitd stopped, which folds the WAL back into jit.db. Either way a
# failure stops the upgrade before the binary changes.
backup_db() {
	local state="$1" dst="$1/jit-upgrade-backup.db"
	if command -v sqlite3 >/dev/null; then
		sudo_jitd "umask 077; sqlite3 -readonly $state/jit.db '.backup $dst'" ||
			die "could not back up $state/jit.db; not upgrading"
	else
		log "sqlite3 not found; stopping jitd to copy the database"
		systemctl stop jitd
		sudo_jitd "cp -a $state/jit.db $dst && if [ -f $state/jit.db-wal ]; then cp -a $state/jit.db-wal $dst-wal; else rm -f $dst-wal; fi" ||
			die "could not back up $state/jit.db; not upgrading (jitd is stopped: sudo systemctl start jitd)"
	fi
	log "database backed up to $dst"
}

# binary_version prints what a jitd binary says it is. Releases before
# -version existed exit on the unknown flag.
binary_version() {
	local v
	v="$("$1" -version 2>/dev/null)" && [ -n "$v" ] && { printf '%s' "$v"; return; }
	printf 'unknown'
}

sudo_jitd() {
	if command -v runuser >/dev/null; then
		runuser -u jitd -- sh -c "$1"
	else
		su -s /bin/sh jitd -c "$1"
	fi
}

log() { printf '==> %s\n' "$*" >&2; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

main "$@"
