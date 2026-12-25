# HighWall Android Probe

This optional companion turns an Android phone into an out-of-band probe and local alert
receiver. It does not host databases, replicas, collectors, or platform APIs.

## Requirements

- Android 7 or newer with Termux, Termux:Boot and Termux:API installed from official releases.
- A trusted local network in which the phone can reach the PC.
- The PC probe listener bound to its LAN address, never the management gateway.

Example PC setup for a phone at `192.168.2.9` and a PC at `192.168.2.11`:

```powershell
# Use a copy of node.exe outside the normal installation path so the firewall
# rule is scoped to this helper and does not inherit broad Python/Node rules.
New-Item -ItemType Directory -Path D:\highwall-runtime\android\bin -Force
Copy-Item -LiteralPath (Get-Command node).Source `
  -Destination D:\highwall-runtime\android\bin\node.exe

powershell -NoProfile -ExecutionPolicy Bypass -File deploy/android-probe/configure-pc-firewall.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File deploy/android-probe/start-pc-probe.ps1
```

The firewall script must run from an elevated PowerShell. It allows inbound TCP `18081`
only from the configured phone address and only for the dedicated runtime executable.
The proxy binds the configured PC address and accepts only `GET /healthz/ready`; `/api`,
approvals, audit, metrics and all other paths return 404. It returns only a minimal ready or
not-ready document. The proxy also enforces the phone source address in application code
and writes the latest allowed probe to `probe-gateway-status.json` under the runtime root.
Port `18080` remains bound to loopback for the management workbench.

The start and firewall scripts read `D:\highwall-runtime\android\phone-probe.json` when it
exists. Copy `phone-probe.example.json` there and update `PhoneAddress` after a DHCP lease
change, then rerun the firewall script and restart the proxy. The user Startup folder may
run `start-pc-probe.ps1` automatically at login; it reads the same runtime file.

## Termux setup

Install the minimal packages inside Termux:

```sh
apt-get update
apt-get install -y curl openssh termux-api
```

Create `~/.highwall`, copy `highwall-probe.sh`, `job-start-highwall.sh` and
`probe.conf.example` there, and rename the example to `~/.highwall/probe.conf` with the real
PC address. Install `boot-highwall.sh` as an executable script under `~/.termux/boot/`.
Termux:Boot must be installed, launched once, and excluded from Android battery optimization.

Some vendor ROMs hold third-party `BOOT_COMPLETED` receivers without running them. Schedule
the job starter as a persisted Android JobScheduler job as well:

```sh
termux-job-scheduler \
  --script "$HOME/.highwall/job-start-highwall.sh" \
  --job-id 17081 --period-ms 900000 \
  --network any --battery-not-low false --persisted true
```

The starter exits immediately when the probe already exists, otherwise it acquires a Termux
wake lock, starts the probe in the background and optionally starts SSH. When
`~/.highwall/enable-ssh` exists, only key-based SSH authentication should already be enabled.

Install `sshd-highwall.conf` as `$PREFIX/etc/ssh/sshd_config.d/90-highwall.conf`, put the
PC backup public key in `~/.ssh/authorized_keys`, run `sshd -t`, and only then create
`~/.highwall/enable-ssh`.

On vendor ROMs, separately allow Termux, Termux:API and Termux:Boot background activity in
the system startup manager and exclude them from battery optimization. On the tested
Huawei Android 11 device, this was required before persisted JobScheduler service starts
were accepted. The ROM still held the third-party `BOOT_COMPLETED` receiver, so a phone
reboot can defer the first probe until the next persisted JobScheduler window. Opening
Termux or `job-start-highwall.sh` restores probing immediately.

## Encrypted control-plane backup

The PC pushes only encrypted control-plane backups to the phone's app-private
`~/highwall-backups` directory:

```powershell
$env:WORKBENCH_POSTGRES_DSN = "postgresql://..."
& .\deploy\android-probe\push-control-backup.ps1

& .\deploy\android-probe\restore-control-backup.ps1 `
  -BackupName control-20261225-144030.hwbackup
```

The scripts prompt twice for a backup passphrase of at least 12 characters. It is never
stored by the scripts or sent to the phone; keep an independent recovery copy of it.
`backup-crypto.mjs` derives an AES-256 key with scrypt and uses AES-256-GCM authenticated
encryption. Plaintext backup and checksum files are removed locally after a successful
encryption or restore. The phone copy is checked with SHA-256 after transfer and set to mode
`600`. Add `-ReplaceExisting` only when intentionally overwriting a non-empty restore target.

Do not run the backup without a passphrase that can still be recovered if the PC is lost.

## Behavior

- Probe `GET /healthz/ready` every 30 seconds with a 5 second timeout.
- Hold an exclusive probe lock so boot, JobScheduler and manual starts cannot create
  duplicate probes or notifications.
- Alert after 3 consecutive non-200 or transport failures.
- Overwrite the same notification ID on recovery and log transitions to
  `~/.highwall/probe.log`.
- Write the latest status atomically to `~/.highwall/status`.
- Do not send case data, audit records, credentials or telemetry to the phone.
