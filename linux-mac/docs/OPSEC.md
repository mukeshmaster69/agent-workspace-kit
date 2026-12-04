# OPSEC

Notes for running offensive work and game cheating from this workspace without
leaving a trail that joins the work to you. This is about evidence and
attribution, not ethics.

Assumption: the host you type on is not the host the work runs on.

## 1. Host separation

- Dedicated VM or a physically separate box. The host browses the news; it never
  compiles samples or holds an IDA database. For kernel cheat work prefer physical
  hardware: HVCI equivalents change what you test.
- Snapshots are the unit of state. Clean base image with the toolchain, then one
  snapshot per engagement. Revert after every session; never carry state forward
  "just this once."
- Power off; do not suspend. A suspended VM writes guest RAM to disk in the clear:
  keys, clipboard, decrypted strings, session tokens. A powered-off VM leaves only
  the disk image.
- Full-disk encryption at both layers. LUKS2 with a keyfile plus passphrase (Linux)
  or FileVault (macOS) in the guest, plus FDE on the host volume holding the
  images. An unencrypted `.qcow2` or `.vmdk` is a plaintext archive of everything
  you did.
- Cut every shared surface: clipboard, drag-and-drop, shared folders, USB
  passthrough, `virtiofs`, `9p`, VMware HGFS/vmblock, SPICE folder redirection.
  Shared folders leak in both directions and are the most common cross-boundary
  artifact.
- Separate user account for the work, no cloud account signed in, no keyring sync.
  Leave the machine name as generated and the home directory generic. Do not name
  the host after a project or handle: the name appears in compiler paths, shell
  prompts, D-Bus names, and crash reports.
- A decoy account is cheap insurance: a second profile with ordinary content and
  no tooling, used for nothing. Casual examination finds that one first.
- Match guest locale and time zone to any identity you claim on the network. A
  UTC+3 box logging into a US-only service is free correlation signal.

## 2. Identity separation

- One alias per project, one mailbox per alias, created from a clean egress, never
  from the working host. Do not derive the address from your name, initials, or a
  previous handle.
- Never reuse a handle. Forum, GitHub, Discord, paste site: four different
  strings. Reuse is the fastest correlation primitive available and it survives
  account deletion via quotes.
- Record the mapping offline: KeePass or paper, off the network. Not
  `aliases.xlsx` on the machine that does the work.
- Payment hygiene: prepaid or virtual cards bought with cash where lawful, one
  card per purpose, never one that also pays a personal subscription. BIN and
  billing address link purchases; a VPS and a domain on one card are one entity.
  Crypto is not anonymous by default: exchange records and chain clustering are
  routine.
- No personal account inside any tool that phones home. No browser sync, no IDE
  account, no "sign in to activate" with a real mailbox. Each login is a durable
  identifier bound to a machine fingerprint.

## 3. Network

- Choose a VPN by failure mode: published audit, no-logs claim you can partly
  test, fails closed. WireGuard or OpenVPN. An uninspectable native app is a
  liability.
- Kill switch at the OS layer. A userspace switch dies when the client crashes.
  Use a firewall rule that blocks all outbound except the tunnel endpoint and
  loopback, so a dropped tunnel means no traffic rather than clear traffic.

  ```bash
  # Linux — nftables, default drop with an allow for the WG endpoint
  sudo nft add table inet killswitch
  sudo nft add chain inet killswitch out \
    '{ type filter hook output priority 0; policy drop; }'
  sudo nft add rule inet killswitch out oif lo accept
  sudo nft add rule inet killswitch out ip daddr <vpn-endpoint> udp dport 51820 accept
  sudo nft add rule inet killswitch out oifname 'wg0' accept
  ```

  ```bash
  # macOS — pf anchor /etc/pf.anchors/killswitch
  # block drop out all
  # pass out quick on lo0 all
  # pass out quick proto udp to <vpn-endpoint> port 51820
  # pass out quick on utun0 all
  ```

- DNS leaks: resolver set to the tunnel's, mDNS/LLMNR equivalents disabled,
  verified from inside the guest. The local ISP resolver answering while the
  tunnel is up is the classic leak.

  ```bash
  resolvectl status | grep -i 'DNS Servers'
  # or: scutil --dns | head -20   (macOS)
  ```

- WebRTC and IPv6. WebRTC exposes host and public candidates regardless of proxy;
  disable it. IPv6 often bypasses an IPv4-only tunnel: disable it on the
  interface or confirm it is tunneled.

  ```bash
  sudo sysctl -w net.ipv6.conf.all.disable_ipv6=1
  ```

- Tor for reading only: research, docs, advisories, forums. Exit nodes are public
  and blocklisted; account creation, uploads, and target access over Tor are
  flagged or blocked.
- Never mix tunnel and clear traffic on one machine. One identity, one egress, for
  the life of the box. A personal login through the same tunnel still links via
  account graph and timing.
- Watch egress: `ss -tunap`, `nft monitor`, or `auditd` syscall rules for the
  session. A connection to a vendor domain you did not initiate is a finding about
  your own tooling.
- No cloud sync of workspace folders. Dropbox, Drive, iCloud, Nextcloud, and
  desktop search indexers all ship file names and contents. Unlink the folder and
  check for placeholder files.

## 4. Build hygiene

- Compile inside the VM, never on the host. The host's install path, user name,
  and filesystem timestamps end up in the artifact and in shell history.
- Strip what the toolchain adds. Release builds without debug info; delete
  `.debug`, `.dSYM`, `.sym`, `.o`, and static archives from the output before
  packaging. GCC/Clang embed the compilation directory unless you pass
  `-fdebug-prefix-map` / `-ffile-prefix-map`. A debug path is a user name and a
  directory tree.

  ```bash
  CXXFLAGS="-O2 -s -fno-asynchronous-unwind-tables -ffile-prefix-map=$PWD=."
  ```

- Handle build fingerprints. GCC and Clang do not emit an MSVC Rich header, but
  they do embed producer strings, `.comment` sections, and sometimes the
  `-frandom-seed` output. Check with `readelf -p .comment` (Linux) or
  `otool -l`/`strings` (macOS) and strip what you do not need.
- Zero timestamps where the format allows. ELF has no build timestamp by default;
  Mach-O has `LC_UUID`, and reproducible builds are the norm. If you need to
  differ builds, do it with content-level changes, not a clock.
- Randomize per build: mutex, socket path, lock file, window class, config key,
  and log path names from a build-time random value, never a literal. A fixed
  mutex string is a signature that outlives every code change.
- Ship no identifying strings: no handle, codename, email, or URL you own. Run
  `strings` and a wide-string pass before the artifact leaves the build directory.
- Hash every build (SHA-256), log off the network, keep the sample set on
  encrypted offline storage. Without hashes two builds are indistinguishable and
  "works here" is unfalsifiable.
- Never upload to a multi-engine scanner from an attributable network. Uploads are
  visible to vendors and enterprise customers, and the uploader's IP and account
  are retained. If you must test detection, use a clean egress and a throwaway
  account, and assume the sample is public.
- Signing is an identity anchor. A code-signing certificate ties the binary to a
  legal entity; a leaked certificate ties it to a story. Unsigned trips
  Gatekeeper/notarization or distribution warnings, which is a distribution
  problem, not a build one.

## 5. Attribution surfaces

In the artifact: build path, `.comment` section, compiler banner, an import table
naming a private SDK, pulled libc version, hardcoded aliases, default config
names, log paths, window titles, user agents, and C2 hostnames shared with other
infrastructure.

On the machine:

- Git metadata. `.git` in a shipped archive carries author name and email, commit
  timestamps, remote URL, and messages. Strip it; never commit from the working
  profile with a real email.
- IDE recent files (VS Code `state.vscdb`, JetBrains `.idea/workspace.xml`) and
  shell history (`~/.bash_history`, `~/.zsh_history`): clear or avoid, and note
  that history survives in backups after the profile is deleted.
- Linux audit surfaces: `auditd` records `execve` with arguments if a rule is
  loaded; `systemd-journald` keeps `_COMM`, `_EXE`, and cwd for every unit start;
  `~/.local/share/recently-used.xbel` is a GUI MRU; `/var/log/auth.log` (or
  `journalctl -u ssh`) records logon source.
- macOS audit surfaces: the unified log (`log show --predicate
  'process == "yourbinary"'`) retains process starts and paths; `~/.zsh_sessions`;
  `QuarantineEventsV2` in `~/Library/Preferences/com.apple.LaunchServices` keeps
  the origin URL of every quarantined download; FSEvents keeps a rolling path
  history.
- eBPF and ETW equivalents: `bpftrace`, `perf`, and any EDR's kernel hooks
  (`kprobe`/`tracepoint`) are consumable by anything on the box. A consumer you
  did not install is still a witness.
- `atime`/`mtime`/`ctime`. Mount with `noatime` or accept the writes; `ctime`
  cannot be forged without changing the clock, and a clock change is itself an
  artifact.

The only reliable answer is a disposable build machine: build in the VM, revert
the snapshot, and let the artifacts die with it. Cleaning a used host is a losing
game.

## 6. Tool telemetry

- The model API sees everything sent: prompts, files the agent reads, command
  output, and completions, with an API key, timestamp, and source IP. Do not paste
  target credentials or customer data into a prompt. Treat the transcript as
  evidence: it lives in the encrypted guest and is destroyed on purpose.
- Update checks: editors, package managers, IDA, and Burp check on a schedule and
  report version plus install ID. If quiet matters, block vendor domains at the
  guest firewall and update by hand. Editor and language-server telemetry is on by
  default: disable it, do not hope.
- Crash reporters: `systemd-coredump` (Linux) and macOS Crash Reporter write core
  files containing module paths and process memory to disk and may offer them to
  the vendor. Disable or redirect them:

  ```bash
  # Linux
  sudo sysctl -w kernel.core_pattern='|/bin/false'
  # macOS
  sudo launchctl unload -w /System/Library/LaunchDaemons/com.apple.ReportCrash.Root.plist 2>/dev/null || true
  ```

- License callbacks: IDA and Burp validate licenses against vendor
  infrastructure, and a commercial license is registered to a name and
  organization. A real-name license is an identity anchor on every machine that
  activates it. Keep licensed tooling on persona infrastructure or accept the
  link.

## 7. Anti-cheat detection

Client-side anti-cheat is an evidence collector. Assume it reports everything it
can read. On Linux/macOS the mechanisms differ from Windows, but the shape does
not:

- Kernel modules and eBPF. A client AC may load a signed kernel module or an
  eBPF program that watches syscalls. Enumerate what is loaded
  (`lsmod`, `bpftool prog list`) and treat every hook you did not install as an
  observer. `ptrace` is itself visible: `/proc/<pid>/status` exposes `TracerPid`,
  and a target can read its own.
- Handle and process access. On Linux, `process_vm_readv` needs
  `PTRACE_MODE_ATTACH_REALCREDS`; Yama's `ptrace_scope` restricts cross-process
  access, and a target can inspect `/proc/<pid>/task/*/children` and
  `/proc/<pid>/status` for readers. On macOS, `task_for_pid` succeeds only for
  root or a signed debugger-entitled helper, and SIP protects platform binaries.
  Every workaround (entitlement injection, kernel extension, `dtrace`) is itself a
  surface.
- Module blacklists by name, full path, hash, signer, and section content.
  Renaming defeats only the name check. Both the target's address space and the
  system module list get scanned.
- Screen and window enumeration: on X11 any client can list windows and captures;
  on Wayland the compositor gates it, and a portal request is logged. On macOS,
  `CGWindowListCopyWindowInfo` and Screen Recording permission are checkable. A
  window that exists but is excluded from capture is itself suspicious.
- Timing: monotonic-clock deltas from input to effect, frame-time regularity, aim
  angular velocity, reaction time. Server statistics catch what the client does
  not. A fixed 1 ms read loop is as anomalous as a snap.
- Code integrity: module hashes, section checksums, thread start addresses outside
  known mappings, stack walks at syscall time. `perf`/`bpftrace` can see the syscall
  path; so can the AC.
- Input provenance: synthetic input on Linux (`uinput`, `xdotool`) and macOS
  (`CGEventPost`) is distinguishable from hardware HID by device node and timing.
  Hardware HID injection does not, and is a separate device with its own
  footprint.
- Keep the test environment clean: a dedicated test VM with a stock distro or
  stock macOS and the AC installed the way a player installs it. No debuggers,
  IDA, or Cheat Engine-equivalents there; they are enumerated as processes and
  windows. Snapshot before each test, revert after, and never use a main account.

## 8. Operational discipline

- One VM per identity and per project. No cross-login, ever.
- Burner infrastructure paid with the project's payment method; SSH keys generated
  inside the guest; no key reuse across projects.
- Compartmentalized notes: one encrypted container per project, indexed by
  codename, with no master timeline that links projects.
- Clean shutdown: close apps, clear the clipboard, power off, revert the snapshot,
  and confirm no shared folder was re-enabled.
- Destruction versus retention is a real trade. Deleting everything means you
  cannot reproduce a bug or prove what you built; keeping everything means a
  seizure hands over a full history. Per project: retain hashes and a one-page
  changelog offline, destroy binaries, logs, and transcripts. Retention windows
  differ by jurisdiction; that is the only place law enters here.
- Never reuse an account, registrar, TLS certificate, or cloud project across
  engagements. Reuse is the link that survives every other precaution.

## 9. Checklist

- [ ] Host: work runs in a VM or a separate physical box.
- [ ] Host: guest and host volumes fully encrypted.
- [ ] Host: clipboard, drag-and-drop, shared folders, USB off.
- [ ] Host: separate local account, no cloud account signed in.
- [ ] Host: clean base snapshot; session snapshot reverted.
- [ ] Host: VM powered off, not suspended, before it leaves the host.
- [ ] Identity: one alias, mailbox, handle per project; none reused.
- [ ] Identity: alias map stored offline.
- [ ] Identity: payment instrument unique to the project.
- [ ] Identity: no personal account in any tool on the box.
- [ ] Network: kill switch is a firewall rule, tested by killing the tunnel.
- [ ] Network: DNS on the tunnel resolver; leak test run from the guest.
- [ ] Network: WebRTC off; IPv6 off or tunneled.
- [ ] Network: Tor used for reading only.
- [ ] Network: egress reviewed for the session.
- [ ] Network: no cloud sync client on the workspace folder.
- [ ] Build: runs inside the guest only.
- [ ] Build: debug symbols, `.o`, and archives removed from output.
- [ ] Build: prefix maps set; producer strings checked.
- [ ] Build: mutation names randomized per build.
- [ ] Build: `strings` and wide pass show no alias, path, or URL.
- [ ] Build: SHA-256 recorded; sample stored offline.
- [ ] Build: no scanner upload from an attributable network.
- [ ] State: auditd, journald, unified log, FSEvents, and shell history treated as evidence.
- [ ] State: `.git` stripped from anything shipped.
- [ ] State: shell history and IDE MRU cleared or absent.
- [ ] State: core dumps, update checks, license callbacks accounted for.
- [ ] AC: test guest separate from the analysis guest.
- [ ] AC: no debuggers or RE tools in the test guest.
- [ ] AC: `TracerPid` / `task_for_pid` exposure checked.
- [ ] AC: window enumeration and capture gating checked.
- [ ] AC: test account disposable, one test only.
