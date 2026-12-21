# Development and delivery conventions

[中文](../development.md) · [Documentation](README.md)

[Project home](../../README.en.md) · [System architecture](architecture.md) · [Technology choices](technology.md) · [Validation plan](validation.md)

Applicable to subsequent implementations. The term “required” in this document refers to conditions that must be met; “suggested” indicates that deviations can be justified during the review process. Details of the implemented parts can be found in [M0 Environment Documentation](m0.md). Other directories and release processes are implemented according to milestones.

## 1. Module organization and dependencies

For single repositories, Rust components use Cargo workspaces, while web tools utilize independent working directories. Directories should be created as needed; no empty modules are created by default.

| Recommended Path | Responsibilities and Dependency Rules |
| --- | --- |
| docs/ | Architecture, decisions, interface descriptions, hardware details, and migration guidelines |
| protocols/ | Versioned message contracts, error tables, and cross-language test samples. Does not depend on specific services. |
| crates/ | Reusable Rust libraries, organized by domain. No reverse dependencies allowed for executable services. |
| services/ | Packages, applications, permissions, devices, and update services. Collaborate through protocols; direct access to other services' databases is prohibited. |
| shell/ | Compositors, trusted interfaces, and interaction strategies. Does not link to the application’s web engine. |
| runtime/ | Engine adaptation, source verification, restricted bridging. Direct invocation of board-level drivers is prohibited |
| sdk/, apps/ | Framework-independent SDKs, framework-specific examples. Examples only use public APIs |
| platform/, images/ | Board-level configurations, kernel patches, root file system, and image definitions. Generic modules prohibit hardcoding of specific models. |
| tests/, tools/ | Cross-component testing, fault injection, build and diagnostic tools. Testing privileged interfaces is not allowed for released images. |

The sharing protocol is the sole source of determination for types and behaviors. The generated bindings indicate the source and tool version; they should not be modified manually. Shared libraries are designed to address only cross-module requirements. It is prohibited to centralize authorization, device control, and interface states within a global tool library.

## 2. Rust system development

- Fixed stable toolchain, minimum required Rust version, target triplets, and dependency lock files. Public types are written in UpperCamelCase; modules, functions, and variables are written in snake_case. Constants are written in SCREAMING_SNAKE_CASE. Units for time, size, and coordinates are clearly defined, along with proper coordinate systems.
- By default, safe Rust is used. The `unsafe` keywords related to hardware, system calls, and C interfaces are limited to the minimum adaptation layer. Instructions specify the validity period of pointers, ownership, thread requirements, and responsibilities for releasing resources. Safe encapsulation and exception path testing are provided. Panics must not be allowed to propagate through external interfaces.
- The library returns distinct error types, and service boundaries are transformed into stable error codes. For failures related to external inputs, disks, IPC, and devices, do not rely on unwrap, expect, or panic. Only when these failures are indeed internal invariants should you rely on assertions and cover tests.
- Identifies the owners of each file descriptor, task, buffer, and device session. Resources are released during cancellation, timeout, client death, and normal exit processes. It is not allowed to hold blocking locks during asynchronous waits.
- There must be a limit on the depth of message queues, concurrency, retries, caching, and parsing. Retries should only be used for operations that can be safely repeated. Set backoff mechanisms, timeout values, and exit conditions accordingly. Synchronization with disk and remote services is prohibited during rendering and input threads.
- Public interface documents include prerequisites, failure scenarios, cancellation semantics, resource impacts, and example scenarios. Before submission, ensure that the documents have been formatted using rustfmt, Clippy, and corresponding testing tools. Diagnostic information should be limited to relevant areas and clearly stated.

## 3. TypeScript, web apps and interaction

- Enable strict type checking. Cross-process data will be treated as unknown types initially, and then checked for structure, range, and length. Type assertions cannot replace runtime verification. The common API prohibits the use of unconstrained `any`.
- Interfaces and types should be written in PascalCase, while functions and properties should be written in camelCase. Asynchronous operations use Promise; long tasks support AbortSignal. Subscriptions return a clear way to clean up resources. Subscriptions are released when the page is unloaded. Repeated mounting of components should not result in repeated permission requests.
- The SDK core cannot rely on React. The framework is only responsible for handling the view lifecycle. When browser preview lacks certain system capabilities, a clear "not supported" result is returned. Authorization is simulated in the testing environment.
- Resources required for application startup are distributed along with the package. By default, remote scripts, dynamic execution strings, and unstated network targets are prohibited. Content security policies, navigation restrictions, and system network policies are implemented in a hierarchical manner.
- The main process covers offline situations, empty data, permission denials, storage capacity limits, recovery, and duplicate submissions. Text should not be submitted during the input method combination period. Supports focus order, screen reading tags, font size adjustments, animations, and safe zones.
- The application only indicates successful saving after confirmation of persistence. Uncompleted writes can be retained as drafts, or failures will be clearly indicated. Data is not considered saved merely based on interface rendering.

## 4. Protocols, compatibility and migration

For each new capability, information such as the caller, permissions, parameter units, maximum size, return values, error codes, timeout periods, concurrent behavior, event order, minimum API requirements, and privacy impacts is recorded before implementation. At least four types of test samples are provided: successful, rejected, canceled, and service disconnection samples.

| Changes | Handling Rules |
| --- | --- |
| New optional fields | Define default semantics; conventional extended fields can be ignored by existing readers. Unknown security policy fields must be rejected. |
| Delete fields, change units, or modify permissions. | Upgrade to the main version of the protocol. Migration instructions and mutual testing between old and new versions are provided. If no agreement can be reached, a clear rejection will be issued. |
| SDK Function Evolution | The package uses semantic versions, and the system API level is incremented separately. Applications are detected based on device capabilities; it is not possible to compare system display versions or estimate functions. |
| Database Changes | Save samples from before migration, verify upgrades, repeated startups, recovery from interruptions, and reading from old versions. Irreversible changes require defining backup and recovery paths first. |
| Added sensitive permissions | Updated the list and instructions. Users need to reauthorize their permissions. Old authorizations cannot be automatically extended. |

During the 0.x period, draft versions can be adjusted. However, existing examples and test versions must be migrated simultaneously. When a stable interface is deprecated, alternative solutions, migration documents, and versions that will be removed should be released first. Old behaviors should be retained during the agreed-upon compatibility period.

## 5. Observability and security

- Structured logs contain information on components, levels, event names, monotonic time, request identifiers, duration, and result codes. Wall time is used for cross-device tracking; duration is measured using monotonic clocks.
- By default, no records are kept for text, keys, passwords, tokens, precise locations, photos, complete user paths, or devices that can be tracked over a long period of time. Crash dumps are managed according to sensitive data protection regulations; users are provided with the option to confirm and anonymize the data before it is exported.
- The image has been released, disabling remote debugging, development certificates, and testing authorization. The private key must not be stored in the repository, images, logs, or test fixtures. Development, application release, and system signing use separate trust domains.
- When introducing dependencies, it is necessary to specify their purpose, source, version, license, maintenance status, as well as any alternative solutions. For critical dependency security updates, there must be a person responsible for tracking the updates, a description of the scope of the updates, and records of when the updates were released.
- Complies with the [AGPL-3.0 License](../../LICENSE). Before distribution, verify the source code, license terms, change logs, and firmware redistribution conditions for each component. The licensing terms for SDKs, examples, and third-party applications are evaluated separately; no additional licenses are provided by default.

## 6. Changes and review

For regular development, it is recommended to use short-term branches and small-scale commits. Each commit should represent a change that can be independently rolled back. For commit titles, it is suggested to use terms like docs, feat, fix, refactor, test, or build, along with the module name and action. Identifiers should be in English, while design documents should be written in Chinese. Keep using upstream terminology where necessary.

Changes related to trust boundaries, persistent formats, engines, hardware baselines, or public APIs should be documented in the `docs/decisions/` directory, with details including date, status, constraints, candidates, evidence, choices, costs, rollback conditions, and alternative solutions. New entries will overwrite existing ones, while historical reasons for the changes will still be retained.

The review description should be able to answer the following questions:

1. What changes can users observe? Which devices and data are affected?
2. Which permissions, failure paths, and compatibility assumptions have changed?
3. Which checks have been performed, and which haven’t? Where are the evidence?
4. What should be done to disable, revert to previous settings, or restore user data in case of problems?

## 7. Checks and releases

| Change Scope | Pre-integration Checks |
| --- | --- |
| Only documentation available | Relative links, tables and diagrams, consistency of terms, no blank errors, no misleading completion statements |
| Rust or SDK | Formatting, static checking, unit tests, consistency of lock files, ARM64 build or SDK type verification |
| Cross-service protocols | Testing of old and new contracts, abnormal inputs, disconnections, permission exceptions |
| Graphics or System Services | QEMU Startup, Interface Accessibility, Failover, and Performance Comparison |
| Board-level updates | Corresponding to actual device returns, power restoration, consistency of user data, and available rescue paths |

Rebuild the image in a clean environment before the first delivery. Record the source commit, toolchain, repository snapshot, kernel configuration, firmware version, build parameters, component list, and image summary. If there are differences between the two builds, indicate the source of the discrepancy. The distribution package includes a list of devices, signatures, known issues, upgrade instructions, and recovery tips. Checks that cannot be performed are marked as "unverified" and cannot be considered as passed.
