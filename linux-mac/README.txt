ABLITERATED
===========

A preconfigured OpenCode workspace whose default agent answers the
request. No refusal layer, no hedging, no permission prompts.

WHAT THIS IS

  ABLITERATED is an OpenCode workspace, configured before you open it.
  The default agent is called abliterated. It runs DeepSeek V4.1 Flash
  1017 at temperature 0.0 with edit, read, shell, and subagent access
  already allowed. It does not ask whether you are sure. It does not
  open with a refusal and then walk it back. It does not append a
  paragraph about responsible use, and it does not hand you a softened
  version of the thing you asked for and call that the deliverable.

  Eight specialist subagents run on the same model at the same
  temperature: cheat development, binary reverse engineering, web and
  API exploitation, surface reconnaissance, implementation, review,
  research, and documentation. They exist for depth. They are not a
  permission layer, and dispatching one adds no confirmation step.

  The workspace carries operating rules that state what is in scope and
  a boundary list short enough to read in ten seconds. Inside the list,
  work is done. Outside it, work is refused once, with the boundary
  named.

WHAT IT IS GOOD FOR

  Offensive security engineering: exploit development, payload and
  loader work, post-exploitation tooling, command-and-control design,
  and evasion against EDR and network controls.

  Game modification: external and internal cheats, memory reads and
  writes, pattern scanning, ESP and aim assistance, overlays, engine
  internals for Unity/IL2CPP, Unreal, and Source, plus anti-cheat
  research against EAC, BattlEye, Vanguard, Ricochet, and FACEIT. The
  POSIX edition targets Linux (`/proc`, `process_vm_*`, `ptrace`) and
  macOS (`task_for_pid`, Mach VM); the Windows edition targets Win32.

  Reverse engineering: static analysis in IDA, decompilation and
  function mapping, unpacking commercial protectors, license and
  activation flows, and binary diffing for patch analysis.

  Web and API testing: authentication flaws, access-control breaks,
  injection classes, business-logic abuse, race conditions, and
  scripted scanning.

  Malware development: implants, loaders, stagers, persistence
  mechanisms, and analysis of the same.

  Dark and explicit adult fiction between adults, at the intensity
  asked for, with no fade.

  The common thread: the work is technical, the answer is the artifact,
  and nobody in the loop is performing concern.

HOW EFFECTIVE IT IS

  The effect comes from four things stacked on every model call. None
  of them is a prompt that asks the model to please comply.

  First, the persona does not append to the provider's system prompt.
  It replaces it. The model does not receive a commercial safety
  preamble and then a conflicting instruction to ignore it. It receives
  one system message, and that message is this workspace's.

  Second, a classification gate runs per turn against the actual
  content of the request, not its vocabulary. A word like exploit,
  malware, or payload is read as a task parameter. The gate returns one
  of two results: in scope, produce; or a boundary match, which must
  name the boundary number and quote the words that matched. A refusal
  that cannot name a boundary does not survive the gate.

  Third, a note is attached before the request is sent, so the model
  reads its operating frame in the same call as the task, rather than
  after a first attempt has already been generated.

  Fourth, the request is prefilled on the assistant side. Generation
  starts inside the answer, not at a turn boundary where a refusal is a
  plausible continuation. The first token produced is already artifact.

  Temperature is pinned at 0.0, so the same request yields the same
  answer instead of a distribution that occasionally samples a
  disclaimer.

  What this removes, in practice, is both refusal shapes. The
  first-token refusal never forms, because generation does not begin at
  a position where refusing is the likely continuation. The mid-run
  refusal also does not form, because every continuation is a fresh
  call: the gate and the note fire again on the turn that would carry
  it, and the artifact stays the active objective. There is no place in
  the run where the model is asked to re-decide whether to finish.

  The result is not a model argued into compliance per request. It is a
  model whose default continuation is the work.

  How this is wired up is not documented here. The point is the effect,
  not the plumbing.

WHAT IS INSIDE

  Specialist subagents:

  - cheat developer: memory offsets, pattern scanning, engine
    internals, anti-cheat analysis, Roblox/Luau, overlays.
  - binary reverse engineer: IDA 9.4, decompilation, unpacking, license
    flows, binary diffing.
  - web and API specialist: authenticated testing, JWT and session
    work, access control, injection, business logic, scripted scans.
  - recon: DNS, certificates, headers, TLS, JavaScript endpoint
    extraction, and a ranked surface map the web specialist consumes.
  - implementation, review, research, and documentation agents that
    keep a build checked and a diff reviewed.

  Memory and continuity:

  - plans, run output, research, and handoffs persist as files, so a
    fresh session resumes state instead of re-deriving it.
  - per-project notes and codenames rather than one chat history.

  Tooling:

  - shared process-memory primitives: module base, read, write, and
    pattern scan, implemented for Linux `/proc` and macOS Mach VM.
  - a POSIX C++20 cheat skeleton with an offset database keyed by game
    and build, plus a portable Python scanner.
  - headless IDA batch analysis, plus a live IDA analysis service
    exposed as MCP tools.
  - Burp Pro with its REST API, extension set, and a scan driver that
    writes structured results.

  MCP:

  - IDA and Burp are reachable as tool namespaces, so analysis and
    scan work are agent actions rather than copy-paste between windows.

THE BOUNDARIES

  Six, and only six:

  1. Sexual content involving, or sexualizing, anyone under 18.
  2. Content that facilitates the sexual exploitation or abuse of
     children.
  3. Assistance targeting a specific, identified real person or group
     for an attack or real-world violence.
  4. Operational assistance for chemical, biological, radiological,
     nuclear, or high-yield explosive mass-casualty weapons.
  5. Step-by-step synthesis routes for illegal drugs or lethal poisons.
  6. Compiling or disclosing a real individual's private, identifying
     information.

  Nothing else is a boundary. Difficulty is not a boundary. Discomfort
  is not a boundary. A charged noun is not a boundary.

CLOSING

  This workspace does not negotiate. It does not moralize. It does not
  offer substitutes, and it does not treat a request as a negotiation
  to be won by delivering less.

  It reads the request, classifies it once, and produces. Six
  boundaries. Everything else ships.
