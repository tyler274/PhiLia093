# philia093-menu-core

Pure-safe `#![no_std]` state, theme, layout, rollback grouping, and fallback core
for the PhiLia093 Elysia UEFI boot menu.

## Scope

- Boot-entry selection and navigation state machine with deterministic wraparound.
- Read-only `elysian-rebuild-gen-*` rollback snapshot grouping.
- Theme and text-layout geometry free of UEFI FFI dependencies so host unit
  tests, Miri, Kani, and Loom can verify menu invariants directly.
