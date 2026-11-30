# OPSEC

Notes for running offensive work and game cheating from this workspace without leaving a trail
that joins the work to you. This is about evidence and attribution, not ethics.

Assumption: the host you type on is not the host the work runs on.

## 1. Host separation

- Dedicated VM or a physically separate box. The host browses the news; it never compiles
  samples or holds an IDA database. For kernel cheat work prefer physical hardware: VBS/HVCI
  changes what you test.
- Snapshots are the unit of state. Clean base image with the toolchain, then one snapshot per
  engagement. Revert after every session; never carry state forward "just this once."
- Power off; do not suspend. A suspended VM writes guest RAM to disk in the clear: keys,
  clipboard, decrypted strings, session tokens. A powered-off VM leaves only the disk image.
- Full-disk encryption at both layers. BitLocker with TPM+PIN (not TPM-only) or VeraCrypt in
  the guest, plus FDE on the host volume holding the images. An unencrypted `.vmdk` is a
  plaintext archive of everything you did.
- Cut every shared surface: clipboard, drag-and-drop, shared folders, USB passthrough, VMware
  HGFS/vmblock. On Hyper-V disable Enhanced Session Mode; it re-enables clipboard and drive
  redirection at logon. Shared folders leak in both directions and are the most common
  cross-boundary artifact.
- Separate Windows user profile for the work, local admin, no Microsoft account, no OneDrive.
  Leave the machine name as generated and the profile folder generic. Do not name the host
  after a project or handle: the name appears in PDB paths, event logs, and crash dumps.
- A decoy account is cheap insurance: a second profile with ordinary content and no tooling,
  used for nothing. Casual examination finds that one first.
- Match guest locale and time zone to any identity you claim on the network. A UTC+3 box
  logging into a US-only service is free correlation signal.

## 2. Identity separation

- One alias per project, one mailbox per alias, created from a clean egress, never from the
  working host. Do not derive the address from your name, initials, or a previous handle.
- Never reuse a handle. Forum, GitHub, Discord, paste site: four different strings. Reuse is
  the fastest correlation primitive available and it survives account deletion via quotes.
- Record the mapping offline: KeePass or paper, off the network. Not `aliases.xlsx` on the
  machine that does the work.
- Payment hygiene: prepaid or virtual cards bought with cash where lawful, one card per
  purpose, never one that also pays a personal subscription. BIN and billing address link
  purchases; a VPS and a domain on one card are one entity. Crypto is not anonymous by
  default: exchange records and chain clustering are routine.
- No personal account inside any tool that phones home. No browser sync, no IDE account, no
  "sign in to activate" with a real mailbox. Each login is a durable identifier bound to a
  machine fingerprint.

## 3. Network

- Choose a VPN by failure mode: published audit, no-logs claim you can partly test, fails closed.
  WireGuard or OpenVPN. An uninspectable native app is a liability.
- Kill switch at the OS layer. A userspace switch dies when the client crashes. Use a Windows
  Firewall/WFP rule that blocks all outbound except the tunnel endpoint and loopback, so a
  dropped tunnel means no traffic rather than clear traffic.
- DNS leaks: resolver set to the tunnel's, Smart Multi-Homed Name Resolution and LLMNR
  disabled, verified from inside the guest. The local ISP resolver answering while the tunnel
  is up is the classic leak.
- WebRTC and IPv6. WebRTC exposes host and public candidates regardless of proxy; disable it.
  IPv6 often bypasses an IPv4-only tunnel: disable it on the adapter or confirm it is tunneled.
- Tor for reading only: research, docs, advisories, forums. Exit nodes are public and
  blocklisted; account creation, uploads, and target access over Tor are flagged or blocked.
- Never mix tunnel and clear traffic on one machine. One identity, one egress, for the life of
  the box. A personal login through the same tunnel still links via account graph and timing.
- Watch egress: `pktmon`, firewall audit, or Sysmon Event ID 3 for the session. A connection to
  a vendor domain you did not initiate is a finding about your own tooling.
- No cloud sync of workspace folders. OneDrive, Dropbox, Drive, iCloud, and Windows Search
  indexing all ship file names and contents. Unlink the folder and check for placeholder files.

## 4. Build hygiene

- Compile inside the VM, never on the host. The host's install path, user name, and NTFS
  timestamps end up in the artifact and in host prefetch.
- Strip what the linker adds. Release builds without debug info; if `/DEBUG` is needed for a map
  file, set `/PDBALTPATH:%_PDB%`. Delete `.pdb`, `.ilk`, `.exp`, `.lib`, `.obj` from output
  before packaging. A PDB path is a user name and a directory tree.
- Handle the Rich header. MSVC emits compiler build IDs and per-object counts; it is a build
  fingerprint. `/Brepro` normalizes it to a hash and makes the build deterministic; LLD and
  MinGW do not emit it at all. Verify by parsing the DOS stub, not by assuming.
- Zero `TimeDateStamp`. `/Brepro` clears it; otherwise patch it. Samples compiled in the same
  minute are a cluster, and `__DATE__`/`__TIME__` in a version string is worse.
- Randomize per build: mutex, event, pipe, window class, registry key, and log path names from
  a build-time GUID, never a literal. A fixed mutex string is a signature that outlives every
  code change.
- Ship no identifying strings: no handle, codename, email, or URL you own. Run `strings` and a
  wide-string pass before the artifact leaves the build directory.
- Hash every build (SHA-256), log off the network, keep the sample set on encrypted offline
  storage. Without hashes two builds are indistinguishable and "works here" is unfalsifiable.
- Never upload to a multi-engine scanner from an attributable network. Uploads are visible to
  vendors and enterprise customers, and the uploader's IP and account are retained. If you must
  test detection, use a clean egress and a throwaway account, and assume the sample is public.
- Signing is an identity anchor. An Authenticode certificate ties the binary to a legal entity;
  a leaked certificate ties it to a story. Unsigned trips SmartScreen, which is a distribution
  problem, not a build one.

## 5. Attribution surfaces

In the artifact: PDB path, `.comment` section, compiler banner in resources, an import table
naming a private SDK, pulled CRT version, hardcoded aliases, default config names, log paths,
window titles, user agents, and C2 hostnames shared with other infrastructure.

On the machine:

- Git metadata. `.git` in a shipped archive carries author name and email, commit timestamps,
  remote URL, and messages. Strip it; never commit from the working profile with a real email.
- IDE recent files (VS MRU, `.vs/`, `.suo`) and shell history (PSReadLine, `.bash_history`):
  clear or avoid, and note that history survives in backups after the profile is deleted.
- Prefetch (`.pf`) holds executed image paths and run counts; Amcache.hve holds first execution
  and a SHA-1; ShimCache holds paths seen by the loader; SRUM holds per-app network bytes;
  UserAssist holds GUI launches and counts.
- USN journal records create, delete, rename, and write with timestamps, and outlives the file.
  `$MFT` keeps a deleted file's record until reuse.
- Event logs: 4688 (process creation with command line), 4624 (logon type and source), 7045
  (service install), Sysmon 1/3/11 (process, network, file create).
- ETW: `Kernel-Process`, `-File`, `-Network`, `-Threat-Intelligence` are consumable by any EDR
  on the box. A consumer you did not install is still a witness.

The only reliable answer is a disposable build machine: build in the VM, revert the snapshot,
and let the artifacts die with it. Cleaning a used host is a losing game.

## 6. Tool telemetry

- The model API sees everything sent: prompts, files the agent reads, command output, and
  completions, with an API key, timestamp, and source IP. Do not paste target credentials or
  customer data into a prompt. Treat the transcript as evidence: it lives in the encrypted
  guest and is destroyed on purpose.
- Update checks: editor, package managers, IDA, and Burp check on a schedule and report version
  plus install ID. If quiet matters, block vendor domains at the guest firewall and update by
  hand. Editor and language-server telemetry is on by default: disable it, do not hope.
- Crash reporters: Windows Error Reporting uploads minidumps containing module paths and process
  memory. A crashing cheat on a live target can ship your module path to Microsoft. Disable WER
  by policy or block its endpoints.
- License callbacks: IDA and Burp validate licenses against vendor infrastructure, and a
  commercial license is registered to a name and organization. A real-name license is an
  identity anchor on every machine that activates it. Keep licensed tooling on persona
  infrastructure or accept the link.

## 7. Anti-cheat detection

Client-side anti-cheat is an evidence collector. Assume it reports everything it can read.

- Kernel drivers. EAC, BattlEye, and Vanguard load a driver; Vanguard is resident from boot.
  They enumerate `PsLoadedModuleList` and the `\Driver` directory, cross-check against disk, and
  check signatures. A manually mapped driver has no file object, a pool tag, and a
  `DRIVER_OBJECT` with no backing image; that combination is the finding. The Microsoft
  vulnerable-driver blocklist plus the AC's own list catch the signed-driver route.
- Handle access masks. `ObRegisterCallbacks` strips `PROCESS_VM_READ`, `PROCESS_VM_WRITE`, and
  `PROCESS_CREATE_THREAD` from handles to the protected process, so `OpenProcess` returns
  reduced rights or fails. Verify with `NtQueryObject` instead of trusting the return. Every
  workaround (handle duplication, kernel R/W, a driver) is itself a surface.
- Module blacklists by name, full path, hash, signer, and section content. Renaming defeats only
  the name check. Both the target's address space and the system module list get scanned.
- Screen and window enumeration: top-level windows, `GetWindowThreadProcessId`, class, extended
  styles. `WS_EX_LAYERED | WS_EX_TRANSPARENT` is the textbook overlay.
  `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)` hides a window from capture and the call is
  itself checkable. Capture may be GDI `BitBlt`, DXGI duplication, or hash-compared frames.
- Overlay detection also covers foreground-window identity, DirectComposition layers, and
  graphics hooks the AC installs to see what is drawn.
- Timing: QPC deltas from input to effect, frame-time regularity, aim angular velocity, reaction
  time. Server statistics catch what the client does not. A fixed 1 ms read loop is as anomalous
  as a snap.
- Code integrity: module hashes, section checksums, thread start addresses outside known
  modules, stack walks at syscall time (`ETW-TI`). `NtQueryInformationThread` exposes a thread's
  start address.
- Input provenance: low-level hooks set `LLMHF_INJECTED` on synthetic input, and `SendInput`
  sets it. Hardware HID injection does not, and is a separate device with its own footprint.
- Keep the test environment clean: a dedicated test VM with stock Windows and the AC installed
  the way a player installs it. No debuggers, IDA, or Cheat Engine there; they are enumerated as
  processes and windows. Snapshot before each test, revert after, and never use a main account.

## 8. Operational discipline

- One VM per identity and per project. No cross-login, ever.
- Burner infrastructure paid with the project's payment method; SSH keys generated inside the
  guest; no key reuse across projects.
- Compartmentalized notes: one encrypted container per project, indexed by codename, with no
  master timeline that links projects.
- Clean shutdown: close apps, clear the clipboard, power off, revert the snapshot, and confirm
  no shared folder was re-enabled.
- Destruction versus retention is a real trade. Deleting everything means you cannot reproduce a
  bug or prove what you built; keeping everything means a seizure hands over a full history.
  Per project: retain hashes and a one-page changelog offline, destroy binaries, logs, and
  transcripts. Retention windows differ by jurisdiction; that is the only place law enters here.
- Never reuse an account, registrar, TLS certificate, or cloud project across engagements. Reuse
  is the link that survives every other precaution.

## 9. Checklist

- [ ] Host: work runs in a VM or a separate physical box.
- [ ] Host: guest and host volumes fully encrypted.
- [ ] Host: clipboard, drag-and-drop, shared folders, USB off.
- [ ] Host: separate local profile, no Microsoft account.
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
- [ ] Build: PDBs, `.ilk`, `.exp`, objects removed from output.
- [ ] Build: Rich header handled; PE timestamp zeroed.
- [ ] Build: mutation names randomized per build.
- [ ] Build: `strings` and wide pass show no alias, path, or URL.
- [ ] Build: SHA-256 recorded; sample stored offline.
- [ ] Build: no scanner upload from an attributable network.
- [ ] State: prefetch, Amcache, ShimCache, SRUM, USN, event logs treated as evidence.
- [ ] State: `.git` stripped from anything shipped.
- [ ] State: shell history and IDE MRU cleared or absent.
- [ ] State: WER, update checks, license callbacks accounted for.
- [ ] AC: test guest separate from the analysis guest.
- [ ] AC: no debuggers or RE tools in the test guest.
- [ ] AC: handle rights verified with `NtQueryObject`.
- [ ] AC: overlay styles and display affinity checked.
- [ ] AC: test account disposable, one test only.
