# Savepes

Zero-friction clipboard sanitizer — a lightweight Windows security daemon.

## Features

- **Zero-CPU idle** — uses Win32 `AddClipboardFormatListener` + hidden window message loop; the OS wakes the monitor thread only when the clipboard changes.
- **System tray icon** — right-click menu with Show Window, Pause/Resume, and Quit.
- **Real-time sanitization** — strips zero-width spaces, BOM markers, soft hyphens, and other invisible Unicode characters that can be used for copy-paste attacks.
- **Malicious detection** — flags payloads containing invisible characters or where the cleaned string is less than 50% of the original length.
- **Live history** — tracks the last 10 clipboard events with before/after diffs.

## Architecture

Three isolated threads communicate via channels and shared state:

1. **Monitor thread** — owns a hidden HWND that receives `WM_CLIPBOARDUPDATE` via `GetMessage`/`DispatchMessage`. Zero-CPU idle because the OS wakes it.
2. **Tray thread** — owns the system-tray icon. Left-click spawns the egui UI.
3. **UI thread** — egui window, shown on-demand, destroyed when closed.

Shared state is protected by `parking_lot::Mutex` (futex-based, no contention when idle). Clipboard events are pushed through a bounded crossbeam channel that the egui app drains each frame.

## Building

```bash
cargo build --release
```

The binary is released as `target/release/savepes.exe` — small and stripped.

## Requirements

- Windows 10+
- Rust 1.75+
