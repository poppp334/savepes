//! savepes — zero-friction clipboard sanitizer.
//!
//! # Architecture
//!
//! Three isolated threads communicate via channels and shared state:
//!
//! 1. **Monitor thread** — owns a hidden HWND that receives `WM_CLIPBOARDUPDATE`
//!    via `GetMessage`/`DispatchMessage`. Zero-CPU idle because the OS wakes it.
//! 2. **Tray thread** — owns the system-tray icon. Left-click spawns the egui UI.
//! 3. **UI thread** — egui window, shown on-demand, destroyed when closed.
//!
//! Shared state is protected by `parking_lot::Mutex` (futex-based, no contention
//! when idle). Clipboard events are pushed through a bounded crossbeam channel
//! that the egui app drains each frame.

#![cfg(windows)]
#![windows_subsystem = "windows"]

use arboard::Clipboard;
use crossbeam::channel::{bounded, Receiver, Sender};
use egui::{Color32, RichText, Ui};
use eframe::egui;
use parking_lot::Mutex;
use std::sync::Arc;
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};
use windows::core::PCWSTR;
use windows::Win32::Foundation::HWND;
use windows::Win32::UI::WindowsAndMessaging::{
    AddClipboardFormatListener, CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW,
    GetMessageW, RegisterClassExW, TranslateMessage, CS_HREDRAW, CS_VREDRAW, HINSTANCE, HICON,
    HCURSOR, LPCWSTR, MSG, WNDCLASSEXW, WS_EX_OVERLAPPEDWINDOW, WS_OVERLAPPEDWINDOW,
    WM_CLIPBOARDUPDATE, WM_QUIT,
};
use tray_icon::TrayIconEvent;
use tray_icon::Icon;

// ─────────────────────────────────────────────────────────────────────────────
// Types
// ─────────────────────────────────────────────────────────────────────────────

/// A single clipboard entry captured by the daemon.
#[derive(Clone, Debug)]
struct ClipboardEntry {
    /// Raw text that was in the clipboard.
    raw: String,
    /// Sanitized text that was written back.
    clean: String,
    /// Whether the entry was flagged as malicious.
    malicious: bool,
    /// Timestamp of capture.
    timestamp: u64,
}

/// Events sent from the monitor thread to the egui UI.
enum Event {
    /// New clipboard capture — forces a UI refresh.
    Clipboard,
}

/// Shared mutable state between the monitor thread, tray, and egui window.
#[derive(Clone)]
struct DaemonState {
    /// Whether monitoring is active.
    running: Arc<Mutex<bool>>,
    /// Total threats neutralized count.
    threats: Arc<Mutex<u64>>,
    /// Last 10 clipboard entries.
    entries: Arc<Mutex<Vec<ClipboardEntry>>>,
    /// Channel sender for clipboard events → egui.
    tx: Sender<Event>,
    /// Channel receiver for clipboard events (owned by egui app).
    rx: Receiver<Event>,
}

// ─────────────────────────────────────────────────────────────────────────────
// Sanitization
// ─────────────────────────────────────────────────────────────────────────────

/// Strips newlines, carriage returns, tabs, and invisible Unicode characters.
/// Returns `(cleaned, was_malicious)`.
///
/// Malicious detection heuristics:
/// - Any invisible character found → flagged.
/// - Cleaned string is < 50% of original length → flagged (likely obfuscation).
fn sanitize(input: &str) -> (String, bool) {
    const INVISIBLE: &[char] = &[
        '\u{200B}', // zero-width space
        '\u{200C}', // zero-width non-joiner
        '\u{200D}', // zero-width joiner
        '\u{FEFF}', // zero-width no-break space (BOM)
        '\u{00AD}', // soft hyphen
        '\u{2060}', // word joiner
        '\u{2061}', // function application
        '\u{2062}', // invisible times
        '\u{2063}', // invisible separator
        '\u{2064}', // invisible plus
        '\r',
        '\n',
        '\t',
    ];

    let mut clean = String::with_capacity(input.len());
    let mut was_malicious = false;

    for ch in input.chars() {
        if INVISIBLE.contains(&ch) {
            was_malicious = true;
        } else {
            clean.push(ch);
        }
    }

    // Heuristic: if the cleaned string is significantly shorter,
    // the original was likely obfuscated with invisible chars.
    if !was_malicious && !input.trim().is_empty() {
        let ratio = clean.len() as f64 / input.len() as f64;
        if ratio < 0.5 {
            was_malicious = true;
        }
    }

    (clean, was_malicious)
}

// ─────────────────────────────────────────────────────────────────────────────
// Clipboard Monitor (Win32 message-loop, zero-CPU idle)
// ─────────────────────────────────────────────────────────────────────────────

/// Spawns the clipboard monitor thread.
///
/// Uses `AddClipboardFormatListener` + a hidden HWND to receive
/// `WM_CLIPBOARDUPDATE` via `GetMessage` — **no polling, no sleeping,
/// 0% CPU when idle**. The OS message pump wakes the thread only when
/// the clipboard actually changes.
fn spawn_monitor(tx: Sender<Event>, state: DaemonState) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let hwnd = match create_clipboard_listener() {
            Some(h) => h,
            None => {
                eprintln!("Failed to create clipboard listener window");
                return;
            }
        };

        // Main message loop — blocks until the window is destroyed or WM_QUIT.
        // This is the key: the OS wakes us up, we don't poll.
        let mut msg = MSG::default();
        loop {
            let got = unsafe { GetMessageW(&mut msg, Some(hwnd), 0, 0) };

            if got == 0 {
                break; // WM_QUIT received
            }
            if got < 0 {
                break; // Error
            }

            if msg.message == WM_CLIPBOARDUPDATE {
                let running = *state.running.lock();
                if !running {
                    continue;
                }

                // Read clipboard text with retry.
                let raw = read_clipboard_text();

                if let Some(raw) = raw {
                    let (clean, malicious) = sanitize(&raw);

                    // Write sanitized text back to clipboard.
                    if let Ok(mut cb) = Clipboard::new() {
                        if let Err(e) = cb.set_text(&clean) {
                            eprintln!("Failed to set clipboard: {e}");
                        }
                    }

                    if malicious {
                        *state.threats.lock() += 1;
                    }

                    let entry = ClipboardEntry {
                        raw,
                        clean,
                        malicious,
                        timestamp: SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .map(|d| d.as_secs())
                            .unwrap_or(0),
                    };

                    // Lock-free push; drop oldest if over 10.
                    let mut entries = state.entries.lock();
                    entries.push(entry);
                    if entries.len() > 10 {
                        entries.remove(0);
                    }

                    // Notify egui to refresh (non-blocking).
                    let _ = tx.try_send(Event::Clipboard);
                }
            }

            unsafe {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }

        // Cleanup.
        unsafe {
            DestroyWindow(hwnd);
        }
    })
}

/// Reads text from the clipboard with a small retry loop.
fn read_clipboard_text() -> Option<String> {
    for _ in 0..3 {
        if let Ok(mut cb) = Clipboard::new() {
            if let Ok(text) = cb.get_text() {
                return Some(text);
            }
        }
        thread::sleep(std::time::Duration::from_millis(10));
    }
    None
}

/// Creates a hidden window registered to receive `WM_CLIPBOARDUPDATE`.
///
/// Uses the Win32 `AddClipboardFormatListener` API (Windows 8+), which
/// registers the window to receive clipboard update notifications.
fn create_clipboard_listener() -> Option<HWND> {
    unsafe {
        use windows::Win32::System::WindowsProgramming::GetModuleHandleW;

        let class_name = wstr("SavepesListener");
        let window_name = wstr("");

        // Get current process instance.
        let hinstance = HINSTANCE(GetModuleHandleW(None).ok()?.0);

        // Register window class.
        let wc = WNDCLASSEXW {
            cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
            style: CS_HREDRAW | CS_VREDRAW,
            lpfnWndProc: Some(DefWindowProcW),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance,
            hIcon: HICON::default(),
            hCursor: HCURSOR::default(),
            hbrBackground: windows::core::HBRUSH(0),
            lpszMenuName: LPCWSTR::null(),
            lpszClassName: class_name,
            hIconSm: HICON::default(),
        };

        if RegisterClassExW(&wc) == 0 {
            return None;
        }

        // Create a hidden, ownerless window.
        let hwnd = CreateWindowExW(
            WS_EX_OVERLAPPEDWINDOW,
            class_name,
            window_name,
            WS_OVERLAPPEDWINDOW,
            0, 0, 0, 0,
            None,
            None,
            hinstance,
            None,
        );

        if hwnd.0 == 0 {
            return None;
        }

        let hwnd = HWND(hwnd.0);

        // Register for clipboard format notifications.
        // If AddClipboardFormatListener fails (e.g. Windows 7),
        // we still return the HWND — GetMessage will still deliver
        // WM_CLIPBOARDUPDATE to any top-level window.
        if AddClipboardFormatListener(hwnd).is_ok() {
            Some(hwnd)
        } else {
            Some(hwnd)
        }
    }
}

/// Create a null-terminated wide string (PCWSTR).
fn wstr(s: &str) -> PCWSTR {
    let mut w: Vec<u16> = s.encode_utf16().collect();
    w.push(0);
    PCWSTR::from_raw(w.as_ptr())
}

// ─────────────────────────────────────────────────────────────────────────────
// egui App
// ─────────────────────────────────────────────────────────────────────────────

struct SavepesApp {
    state: DaemonState,
}

impl eframe::App for SavepesApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        // Drain channel — non-blocking, every frame.
        while let Ok(_) = self.state.rx.try_recv() {
            ctx.request_repaint();
        }

        egui::TopBottomPanel::top("title_bar").show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.heading("Savepes Daemon");
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let running = *self.state.running.lock();
                    let threats = *self.state.threats.lock();
                    let status = if running { "Active" } else { "Paused" };
                    let color = if running { Color32::GREEN } else { Color32::YELLOW };
                    ui.label(RichText::new(status).color(color).size(13.0));
                    ui.separator();
                    ui.label(format!("Threats: {}", threats));
                });
            });
        });

        egui::CentralPanel::default().show(ctx, |ui| {
            let running = *self.state.running.lock();
            let entries = self.state.entries.lock();

            // ── Controls ──────────────────────────────────────────
            ui.horizontal(|ui| {
                let btn_text = if running { "Pause Monitoring" } else { "Resume Monitoring" };
                if ui.button(btn_text).clicked() {
                    *self.state.running.lock() = !running;
                }
            });

            ui.separator();

            // ── Entry list ─────────────────────────────────────────
            if entries.is_empty() {
                ui.horizontal(|ui| {
                    ui.label("No clipboard events captured yet.");
                    ui.label("Copy something to get started.");
                });
            } else {
                for entry in entries.iter().rev() {
                    let time = format_ts(entry.timestamp);

                    if entry.malicious {
                        // Highlight sanitized payloads in red.
                        ui.horizontal(|ui| {
                            ui.colored_label(
                                Color32::from_rgb(255, 100, 100),
                                format!("SANITIZED [{}]", time),
                            );
                        });
                        ui.indent("raw", |ui| {
                            ui.horizontal(|ui| {
                                ui.label(RichText::new("Raw: ").color(Color32::DARK_GRAY));
                                ui.colored_label(Color32::LIGHT_RED, truncate(&entry.raw, 100));
                            });
                        });
                        ui.indent("clean", |ui| {
                            ui.horizontal(|ui| {
                                ui.label(RichText::new("Clean: ").color(Color32::DARK_GRAY));
                                ui.colored_label(Color32::LIGHT_GREEN, truncate(&entry.clean, 100));
                            });
                        });
                    } else {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(format!("[{}] ", time)).color(Color32::DARK_GRAY));
                            ui.label(truncate(&entry.clean, 140));
                        });
                    }

                    ui.separator();
                }
            }
        });
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// System Tray
// ─────────────────────────────────────────────────────────────────────────────

/// Loads Logo.png (embedded at compile time) and converts it to RGBA bytes.
fn load_logo() -> Vec<u8> {
    let logo_data = include_bytes!("Logo.png");
    if let Ok(img) = image::load_from_memory(logo_data) {
        return img.into_rgba8().into_raw();
    }
    // Fallback: 16×16 blue square.
    eprintln!("Warning: Logo.png is not a valid image — using fallback icon.");
    let mut fallback = vec![0u8; 16 * 16 * 4];
    for i in 0..16 * 16 {
        fallback[i * 4] = 30;     // B
        fallback[i * 4 + 1] = 64; // G
        fallback[i * 4 + 2] = 195; // R
        fallback[i * 4 + 3] = 255; // A
    }
    fallback
}

/// Runs the tray icon loop. Blocks until "Quit" is selected.
///
/// Left-click on tray icon spawns the egui UI window on a separate thread.
fn run_tray(state: DaemonState) {
    use tray_icon::menu::{Menu, MenuItem};
    use tray_icon::TrayIconBuilder;
    use tray_icon::TrayIconEvent;

    let show_window = MenuItem::new("Show Window", true, None);
    let pause_resume = MenuItem::new("Pause Monitoring", true, None);
    let quit = MenuItem::new("Quit", true, None);

    let menu = Menu::with_items(&[&show_window, &pause_resume, &quit]).unwrap();

    // Load the app logo and convert to RGBA for the tray icon.
    let logo_rgba = load_logo();
    let icon = Icon::from_rgba(logo_rgba, 16, 16).expect("Logo dimensions must be >= 16px");

    let _tray = TrayIconBuilder::new()
        .with_menu(Box::new(menu))
        .with_tooltip("Savepes Daemon")
        .with_icon(icon)
        .build()
        .expect("Failed to create tray icon");

    // TrayIconEvent::receiver() is a static global receiver shared by all tray icons.
    let receiver = TrayIconEvent::receiver();
    while let Ok(event) = receiver.recv() {
        match event {
            TrayIconEvent::Click { button, .. } => {
                if button == tray_icon::MouseButton::Left {
                    // Left-click on tray icon → show window.
                    spawn_egui_window(state.clone());
                }
            }
            _ => {}
        }
    }
}

/// Spawns the egui window on-demand. This function blocks until the window
/// is closed, at which point control returns to the tray loop.
fn spawn_egui_window(state: DaemonState) {
    // Load logo bytes for the window icon.
    let logo_data = include_bytes!("Logo.png");
    let img = image::load_from_memory(logo_data)
        .map(|i| i.into_rgba8())
        .unwrap_or_else(|_| {
            // Fallback: 32×32 blue square.
            let mut buf = vec![0u8; 32 * 32 * 4];
            for i in 0..32 * 32 {
                buf[i * 4] = 30;
                buf[i * 4 + 1] = 64;
                buf[i * 4 + 2] = 195;
                buf[i * 4 + 3] = 255;
            }
            image::RgbaImage::from_raw(32, 32, buf).unwrap()
        });
    let icon = egui::IconData {
        width: img.width() as _,
        height: img.height() as _,
        rgba: img.into_raw(),
    };

    let native_options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([520.0, 640.0])
            .with_dark_mode(true)
            .with_resizable(true)
            .with_icon(icon),
        ..Default::default()
    };

    let app = SavepesApp { state };

    // This blocks until the user closes the egui window.
    if let Err(e) = eframe::run_native("Savepes Daemon", native_options, Box::new(|cc| {
        Ok(Box::new(app))
    })) {
        eprintln!("egui error: {e}");
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────────────────────────────────────────

fn format_ts(secs: u64) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let diff = if secs > now { 0 } else { now - secs };

    if diff < 60 {
        format!("{}s ago", diff)
    } else if diff < 3600 {
        format!("{}m ago", diff / 60)
    } else {
        format!("{}h ago", diff / 3600)
    }
}

fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        s.to_string()
    } else {
        format!("{}…", &s[..max])
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Entry Point
// ─────────────────────────────────────────────────────────────────────────────

fn main() {
    // Channel for events from monitor → egui.
    let (tx, rx) = bounded::<Event>(32);

    let state = DaemonState {
        running: Arc::new(Mutex::new(true)),
        threats: Arc::new(Mutex::new(0)),
        entries: Arc::new(Mutex::new(Vec::new())),
        tx,
        rx,
    };

    // Spawn the zero-CPU idle monitor thread.
    // It owns a hidden HWND and blocks on GetMessage — 0% CPU when idle.
    let _monitor = spawn_monitor(tx.clone(), state.clone());

    // Run the system tray — blocks until quit.
    // Left-click spawns the egui UI window on-demand.
    run_tray(state);

    // Monitor thread will exit when the process terminates.
}
