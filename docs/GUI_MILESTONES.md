# GUI and application launcher milestones

**Status:** PR candidate — ready for owner review. This document does not change the canonical [`MILESTONES.md`](MILESTONES.md) and claims no GUI components exist yet. It proposes a user-space GUI track (GUI-0 through GUI-8) built entirely on existing kernel primitives.

## PR proposal summary

| Field | Value |
|---|---|
| Task | GUI-0: platform and protocol decisions (design only) |
| Owned paths touched | `docs/GUI_MILESTONES.md` only |
| Summary | Proposes a user-space GUI track for xeroOS: `displayd`, `inputd`, `compositor`, `launcherd`, a graphics library, UI toolkit, and demo applications. GUI-0 is design-only — no syscall number, no ABI change, no kernel code. Subsequent slices need `user/Cargo.toml`, `kernel/build.rs`, and `Makefile` integration (owner-only reserved files). |
| Verification | docs only; no code to build or test in this slice |
| Integration needed | none for GUI-0; later slices name exact `file:line` changes for owner approval |
| Limitations | GUI-0 produces no visible desktop; it only selects devices, pixel format, service boundaries, and capability flow. No display driver, input stack, compositor, or launcher is implemented here. |

xeroOS can add a Rust desktop without moving graphics policy into the kernel. The kernel already provides domains, jobs, capability handles, shared memory, device grants, MMIO, interrupts, DMA, and ELF process startup. It does not yet provide a display driver, input stack, compositor, window protocol, or interactive launcher. The user shell is scripted and has no ring-3 console input.

The proposed approach keeps display, input, composition, and launch policy in Rust user-space services. The kernel remains responsible for isolation, device authority, resource charging, process lifecycle, and revocation. The first target is a QEMU desktop with a basic 2D display and no GPU acceleration.

## Goals and non-goals

The initial goal is a user who can boot xeroOS, see a desktop, launch a small Rust application, interact with it using a keyboard and pointer, and close it without disturbing other applications. The first implementation should favor a visible, testable path over compatibility with Linux desktop APIs.

The initial track does not include 3D acceleration, Wayland or X11 compatibility, multiple monitors, a Linux syscall personality, a general package installer, or power management. Those can be separate projects after the 2D device path, service boundaries, and security properties are stable.

## Current repository baseline

The current milestone document marks M0–M8 complete, M9 in progress, and M10 stages B1–B6c complete. It lists no GUI or interactive input milestones. The architecture assigns device drivers and other non-core services to user space. The kernel already supports `DeviceGrant`, `SYS_MMIO_MAP`, interrupt waits, DMA grants, `MemoryObject`, capability transfer, and job kill.

The build currently targets x86_64 and has a separate `no_std` Rust user workspace. User programs are static ELF images. A GUI track should use that toolchain and process model rather than introducing a second runtime or adding a compositor to the kernel.

Relevant design references include [`ARCHITECTURE.md`](ARCHITECTURE.md), [ADR-0002: The Three Orders](adr/0002-three-orders.md), [ADR-0038: Jobs, budgets, and kill](adr/0038-jobs-budgets-and-kill.md), and [ADR-0042: Rust userland](adr/0042-rust-userland.md).

## Proposed component boundaries

The first version can use four user-space components. Early milestones may combine them into fewer binaries while preserving these authority boundaries.

| Component | Responsibility | Authority it should receive |
|---|---|---|
| `displayd` | Owns the display device, mode, scanout buffer, and present operation. It exposes a bounded display service. | The display `DeviceGrant`, required MMIO/IRQ/DMA authority, and only the memory objects needed for scanout. |
| `inputd` | Reads keyboard and pointer events and sends normalized events to the desktop session. | Input-device grants and a bounded event channel. It does not receive application file or process handles. |
| `compositor` | Owns windows, focus, clipping, composition, and close requests. It combines client surfaces and asks `displayd` to present the result. | Display-service capability, input-service capability, and attenuated read access to each client surface. |
| `launcherd` | Lists approved applications, creates a job for each launch, passes only requested capabilities, and closes the whole job. | The application catalog, spawn authority, and the narrow directory or service capabilities approved for each application. |

An application receives a capability to its own surface and the event stream for its focused window. It does not receive raw display or input-device authority. The compositor does not receive a global filesystem root or a global process list.

For the first working desktop, `displayd`, `inputd`, and `compositor` may run as one trusted session service. Their interfaces should still be separated in Rust modules so they can be split into processes without changing the client-facing window protocol.

## Proposed milestone sequence

The IDs below form a separate GUI track. They are not new M-series milestones until the owner chooses to add them to the canonical table. GUI-0 is the active proposal; GUI-1 through GUI-8 are future slices, each requiring its own task row in `docs/TASKS.md` before implementation begins.

| ID | Milestone | Exit evidence |
|---|---|---|
| GUI-0 | Platform and protocol decisions | A reviewed design selects the first QEMU display/input devices, pixel format, service boundaries, resource bounds, and capability flow. |
| GUI-1 | Rust graphics core and headless demo | A ring-3 Rust ELF draws a test pattern into a bounded surface; deterministic tests validate dimensions, clipping, pixel format, and damage rectangles. |
| GUI-2 | User-space display driver | A Rust service presents the test pattern on the QEMU display through a device capability. A screenshot or equivalent captured frame verifies visible output. |
| GUI-3 | Keyboard and pointer input | A test application receives normalized events only while focused. Invalid and overflowing event traffic is bounded. |
| GUI-4 | Compositor and window protocol | Two independent applications display separate surfaces. Moving, resizing, focus changes, and close work without giving clients device authority. |
| GUI-5 | Rust UI toolkit | A small Rust application uses shared text, layout, control, and event components instead of drawing every widget itself. |
| GUI-6 | Application launcher | A user can list, launch, switch to, and close at least two approved applications. Each launch gets a separate job and explicit handles. |
| GUI-7 | Desktop shell and core applications | A terminal and file browser operate through explicit service and directory capabilities. Closing either application kills its complete job. |
| GUI-8 | Hardening and usability | Adversarial tests cover resource exhaustion, malformed requests, revocation, crashes, focus privacy, and close-to-reclaim behavior. Accessibility and desktop polish have a documented minimum. |

## GUI-0: choose the first platform and protocol

### Work

1. Decide how QEMU supplies pixels. Compare a simple linear framebuffer path with a 2D virtio display device. Prove that the chosen device appears in the current PCI scan and can be granted to a ring-3 driver. Do not assume that existing virtio console or block code directly supports graphics.
2. Decide how QEMU supplies input. Prefer a device with a documented event queue and a capability-controlled interrupt path. Keep a host-injected test path for automated input tests.
3. Specify a small client protocol before implementing windows. Define create, resize, damage, present, focus, event delivery, and destroy operations. Include fixed-width message fields, maximum sizes, versioning, error codes, and deadlines.
4. Choose one 32-bit pixel format for the first display path, such as `B8G8R8A8` or `R8G8B8A8`. Record channel order, alpha treatment, stride, alignment, and byte order. Do not accept formats the backend cannot present.
5. Set explicit limits for screen dimensions, window dimensions, surface bytes, in-flight requests, windows per job, and queued input events. The kernel's job frame limits remain the final bound on pages.
6. Record the capability flow for starting the session service, granting device authority, sharing a surface, delivering focused input, revoking a dead client's surface, and terminating a window's job.

### Acceptance tests

- The documented QEMU command launches the selected display and input devices with the existing boot path.
- Discovery reports the selected devices and their capabilities. An unrelated domain cannot map their BARs or wait on their interrupts.
- A table lists each service handle, its rights, its holder, and how revocation works.
- Every size and queue limit has a defined refusal behavior. Oversized or malformed requests fail without allocating unbounded memory.

### Gate

Do not add a syscall number or change an existing syscall ABI in this phase. If the design needs a new ABI operation, document the exact operation and proposed semantics for owner review before implementation.

## GUI-1: build a Rust graphics core and headless demo

### Work

Create a small `no_std` graphics library in the user workspace. Keep device-specific register code out of this library. Provide checked surface metadata, pixel writes, rectangle fill, clipping, simple line drawing, and damage-region accumulation. A first version can use a fixed bitmap font or a small, clearly licensed bitmap font asset.

Add a demo ELF that draws a color grid, labeled rectangles, and a changing counter into a caller-provided surface. The test should work before a display device exists. It can verify a checksum or compare selected pixels through a test probe.

### Acceptance tests

- Width, height, stride, and byte-count arithmetic uses checked operations and refuses overflow.
- Zero-sized, unsupported, unaligned, and over-limit surfaces fail cleanly.
- Rectangles outside the surface are clipped without wrapping coordinates or writing outside the buffer.
- Drawing tests cover each corner, a one-pixel surface, maximum accepted dimensions, and the last row and column.
- The test pattern has stable expected pixels or a stable checksum for each supported pixel format.
- No application code can select an arbitrary physical address as a surface.

## GUI-2: present pixels through a user-space display driver

### Work

Implement the chosen backend in a Rust user-space service. The service owns the display `DeviceGrant`; it configures the display, allocates or receives a bounded scanout buffer, copies or submits the test surface, and presents it. Begin with a CPU-composited 2D path. Defer GPU command submission and acceleration.

If the device requires DMA, use the existing memory-object and DMA-grant path. Map only the frames used by the display service. Keep mappings live until device completion or until the documented reset path proves that the device can no longer access them.

### Acceptance tests

- A ring-3 test draws the GUI-1 pattern and the host captures a QEMU screenshot or a deterministic display frame.
- The guest validates the device's reported dimensions, format, stride, and memory requirements before allocation.
- Bad BAR indices, wrong device IDs, failed mode changes, timeouts, and invalid DMA ranges fail without kernel panic.
- Revoking the device stops new operations and leaves no application with a direct device handle.
- A wedged device produces bounded failure; it does not hold a kernel lock or block unrelated jobs.
- The test runs with the display absent and reports a clear startup error rather than hanging boot.

## GUI-3: deliver keyboard and pointer events

### Work

Add a user-space input service for the chosen QEMU device. Translate raw device events into a small stable event model: key down/up, pointer motion, buttons, and device removal. Keep raw scan codes and device details inside the driver.

The session service owns focus. `inputd` sends events to the session, and the compositor routes key events to the focused window. Pointer events may be used to choose focus. Do not broadcast keystrokes to every application.

### Acceptance tests

- A host-side or QEMU automation test injects key down/up, pointer movement, and a button press. One Rust app displays the received values.
- A background app receives no key events while another window owns focus.
- Focus transfer changes the destination on the next event without duplicating it to the former focus.
- Unknown keys, device disconnect, malformed event records, queue-full conditions, and duplicate button transitions have documented behavior.
- Event queues have fixed limits and overflow policy. A flooding application cannot starve the compositor or input service.
- An application cannot open the device directly unless a separate device capability is explicitly granted.

## GUI-4: implement the compositor and window protocol

### Work

Create a Rust compositor that accepts bounded client surfaces, clips them to the screen, composes them in z-order, tracks damage, and submits updated regions to `displayd`. Start with rectangular windows and software composition. Add decorations and move/resize only after the basic surface lifecycle is correct.

Each surface must be backed by an explicit memory object. The client may write its own surface. The compositor receives only the rights needed to read and present it. The client cannot choose a physical address, write another client's surface, or alter the scanout allocation.

Keep window IDs local to a session and validate every request against the caller's registered surface. Use a handle or opaque token with generation protection rather than trusting a guessable integer as authority.

### Acceptance tests

- Two separate ELF applications display distinguishable surfaces at the same time.
- The compositor correctly clips at all screen edges and composes overlapping windows in the documented order.
- Surface dimensions, stride, pixel format, and damage rectangles are validated on every update.
- A client cannot reference a different client's surface or ask for read/write rights it was not granted.
- Closing a window revokes its surface access, releases the surface pages, and leaves the other window responsive.
- A crashed client is removed without restarting the kernel or corrupting the scanout buffer.
- A deliberately slow client does not block event delivery or presentation for other windows.

## GUI-5: create a small Rust UI toolkit

### Work

Build a library above the window protocol. Keep the first toolkit small: layout containers, labels, buttons, text entry, focus order, keyboard navigation, pointer events, invalidation, and a basic theme. Use a simple bundled bitmap font initially. Add font rasterization, richer shaping, and international text after the display and input paths are stable.

Keep rendering deterministic and avoid implicit global services. A widget tree belongs to the application. The toolkit sends bounded drawing or surface updates through the same window protocol as any other client.

### Acceptance tests

- A demo displays a label, button, and text field. Mouse and keyboard input both activate the button and update the field.
- Tab order and focus are visible. The app can be operated without a pointer for the controls in scope.
- Invalid UTF-8, long labels, long text input, and repeated redraw requests remain bounded and do not panic.
- Layout tests cover empty containers, minimum size, over-constrained width, and screen-edge placement.
- The toolkit has no direct device or global filesystem dependency.

## GUI-6: build the launcher

### Work

Create `launcherd` as a Rust user-space application. Begin with a small trusted catalog that names already-built static ELF applications. Add package discovery only after xero's package installation and metadata policies are defined.

The launcher should show an application list, start an app as a child of a new job, track the returned process handle, switch focus, and close the full job. Each application receives only the directory, display-surface, event, and service handles it needs. The launcher should not receive a global process scan capability.

### Acceptance tests

- The launcher lists at least two applications and starts each in a separate job.
- Each app receives a separate address space and only its explicitly granted handles.
- A failed or malformed ELF produces an error in the launcher and does not stop other apps.
- Selecting a running app switches focus. Closing it kills the entire job tree and removes its windows.
- Repeated launch/close cycles return the live process, thread, surface, and memory counts to baseline.
- An app cannot relaunch itself after its job is killed or obtain authority from the launcher's own handles.

## GUI-7: add a desktop shell and core applications

### Work

Add the minimum session shell needed to make the launcher practical. Provide a task switcher, a close action, a status area, and an error surface for app launch failures. Add a terminal and a basic file browser as separate user-space applications. The terminal can initially launch the existing scripted shell or a later interactive shell; it must not become a kernel console.

The file browser starts from a directory capability granted by the supervisor. It must not discover a global root or read unrelated directories. File mutation remains subject to the existing filesystem rights and later filesystem-server semantics.

### Acceptance tests

- The session can launch, focus, hide or switch, and close each core application.
- Closing a terminal or file browser kills its job and child processes.
- The file browser can list and open only its granted directory subtree. Attempts to escape or widen the subtree fail.
- The desktop stays usable if a core application crashes or exits with a nonzero status.
- An app cannot block the close action by refusing to cooperate or holding an IPC request forever.

## GUI-8: harden the desktop and make it usable

### Security and resource tests

- Flood window creation, input events, damage messages, and surface updates. Each job stays within its frame and thread limits, and the compositor retains reserved resources.
- Submit malformed protocol versions, truncated messages, invalid handles, stale tokens, overflow dimensions, and out-of-bounds rectangles. Each request is refused without panic or memory corruption.
- Revoke an app's surface while it is updating. The compositor must stop accepting updates and must not access a freed or revoked mapping.
- Kill a rendering app while it owns queued work. Queued messages are drained or discarded under a deadline, and its surfaces and handles are released.
- Kill or freeze the display service in a test. The kernel remains responsive, the supervisor reports the failure, and restart does not revive stale surface handles.
- Measure close-to-full-reclaim time for CPU-bound, input-blocked, and IPC-blocked apps against the documented bound of one scheduling timeslice plus one syscall. Record actual QEMU timing and measure resource reclaim, not only process exit status.
- Measure input and compositor latency during one saturated application. Document the target and the QEMU/hardware conditions under which it is met.

### Usability scope

Before calling the first GUI release usable, include readable default text, visible focus, keyboard navigation for the launcher and essential controls, a visible error state, and a way to close a frozen app. Document supported screen sizes and input devices. Add screen-reader support, localization, HiDPI scaling, color themes, clipboard, and window persistence as explicit later work unless the owner promotes them into the MVP.

## Three Orders acceptance rules

| Order | GUI-specific rule | Evidence required |
|---|---|---|
| I — Yield | The user can close any application, including one that is spinning, blocked, or flooding requests. Closing it terminates the complete job and frees its surfaces and handles. | Measured kill-to-full-reclaim time, blocked-operation tests, service restart tests, and no stuck kernel locks. |
| II — Bound | Each app has explicit frame, thread, window, surface, queue, and request limits. The compositor, input service, and supervisor retain reserved resources. | Per-job accounting checks, memory and queue exhaustion tests, and latency measurements while one app is saturated. |
| III — Consent | Device handles stay with their drivers. Apps receive only their own surfaces and focused event stream. Files and service endpoints are passed explicitly and can be revoked. | Ring-3 denial tests for device MMIO, cross-app surface reads/writes, unfocused key input, and directory escape. |

A passing screenshot is not sufficient evidence for these orders. The tests must also prove what a client cannot access and that a client can be stopped without taking down the session.

## Dependency and delivery plan

The recommended implementation order is GUI-0, GUI-1, GUI-2, GUI-3, GUI-4, GUI-5, GUI-6, GUI-7, then GUI-8. GUI-1 can proceed while the device choice is being validated because its surface renderer is backend-independent. GUI-2 and GUI-3 can proceed in parallel after GUI-0 only if their device choices and shared kernel integration paths are coordinated. The compositor and launcher should not begin device-specific work before their service protocols and authority flow are reviewed.

For the first visible demo, stop after GUI-6. It should show the launcher, accept input, start two Rust applications, switch focus, and close either app. GUI-7 adds daily-use tools. GUI-8 supplies the hardening evidence required before treating the desktop as a reliable system component.

Keep each implementation slice small and independently bootable. Use separate tasks for the display backend, input backend, compositor protocol, toolkit, and launcher. Any task that needs reserved kernel files or a syscall ABI change must name the exact file and proposed interface for owner approval. Do not put multiple service integrations into a supposedly isolated task if they share kernel integration files.

## Risks and decisions to resolve

- **Display-device support:** the current milestone proves virtio console and block, not virtio graphics. Validate the device model and QEMU configuration before selecting the driver path.
- **Input-device support:** verify which emulated device has a usable PCI grant and interrupt route. Keep host automation separate from production authority.
- **Frame ownership:** define whether scanout memory is owned by `displayd` or the compositor. Keep one owner and use explicit shared-memory capabilities for all other access.
- **Service failure:** define whether the compositor is restarted with a fresh session or the whole graphical session restarts. Old handles and surfaces must remain revoked.
- **Blocking protocol:** all client requests need bounded deadlines, queue sizes, and cancellation behavior. A client must not hold a spinlock while waiting for device completion or another service.
- **Rust dependencies:** the current user workspace builds offline and uses `no_std`. Prefer small in-repository libraries or vendored, pinned dependencies that build without network access.
- **ABI changes:** the existing syscall ABI is fixed by repository policy. Prefer the current IPC, memory-object, job, and device-grant mechanisms. Propose any required ABI change explicitly instead of assigning a number in this roadmap.

## Definition of the first GUI release

The first GUI release is ready when a QEMU boot reaches a visible Rust launcher, keyboard and pointer input can launch and focus two independent Rust applications, each app has its own job and surface, and closing either app releases its complete resources. The display and input device handles remain outside untrusted applications. Tests show that malformed requests, a busy application, and one crashed app do not panic the kernel or stop the rest of the session.
