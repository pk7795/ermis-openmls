# OpenMLS bindings core

Binding-neutral mobile MLS implementation shared by the UniFFI and Flutter
adapters.

Dependency direction:

```text
openmls-uniffi ───────────┐
                         ├──> openmls-bindings-core ──> OpenMLS crates
openmls-flutter-bindings ─┘
```

This crate owns MLS group operations, identities and key packages, SQLite
persistence, stable internal error categories, and wire-neutral DTOs. It must
not depend on `uniffi`, `flutter_rust_bridge`, Swift, Kotlin, Dart, CocoaPods, or
Gradle.

The adapter crates own only their FFI annotations, ownership conventions,
generated code, public DTO conversion, and error mapping.

`Group::save_state` persists one complete group checkpoint in a provider
transaction. All public state, receiver secrets and configuration rows commit
together before the call succeeds. A failed statement rolls back earlier rows;
an indeterminate commit makes the provider unavailable through the existing
transaction guard. SQLite durability settings remain unchanged. Applications
must still persist their recovery proof before saving the receiver ratchet and
publish decoded data only after their required durable boundaries succeed.
This transaction covers one group checkpoint, rather than multiple messages.

Run its contract tests with:

```bash
cargo test -p openmls-bindings-core --all-targets
```

