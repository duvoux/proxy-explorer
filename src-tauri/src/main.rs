// Proxy Explorer as a desktop app: the page of https://duvoux.net/proxy, built from this repository and shown
// in the system's web view, plus the bridge (public/proxy/proxy-bridge.py built as a standalone executable)
// started by the app. The bridge has two listeners, both on 127.0.0.1 only: the proxy itself (8888 when that
// port is free, otherwise a free one; the page shows which) and the control API for the page, on a free port.
// The page is opened with the API's address and token in its URL fragment, as when you click the link the
// bridge prints, so it connects at once.
//
// The page gets no access to the native side (no Tauri permissions): it talks to the bridge over HTTP like
// in a browser, and the bridge accepts only this app's origin. The app never changes the system's proxy
// settings and never installs the certificate authority: pointing an application at the proxy, and trusting
// the authority, stay your own decisions (the page shows how, and how to undo them). The bridge is stopped
// when the app quits.
//
// Options: the app passes its own command-line arguments to the bridge (e.g. `--port 9090 --capture
// --passthrough '*.bank.example'`); with none, capture stays off until you turn it on in the page.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::net::TcpListener;
use std::sync::Mutex;

use tauri::{Manager, RunEvent, Url, WebviewUrl, WebviewWindowBuilder};
use tauri_plugin_dialog::{DialogExt, MessageDialogKind};
use tauri_plugin_opener::OpenerExt;
use tauri_plugin_shell::process::{CommandChild, CommandEvent};
use tauri_plugin_shell::ShellExt;

/// The proxy's usual port: the one applications are pointed at (curl --proxy http://127.0.0.1:8888)
const PROXY_PORT: u16 = 8888;

struct Bridge(Mutex<Option<CommandChild>>);

/// The app's own pages: tauri://localhost (macOS, Linux) or http://tauri.localhost (Windows)
fn is_app_url(url: &Url) -> bool {
    matches!(url.scheme(), "tauri" | "asset") || url.host_str() == Some("tauri.localhost")
}

/// The page in the system's language: French, Spanish, otherwise English
fn page() -> &'static str {
    let locale = sys_locale::get_locale().unwrap_or_default().to_lowercase();
    if locale.starts_with("fr") {
        "proxy.html"
    } else if locale.starts_with("es") {
        "es/proxy.html"
    } else {
        "en/proxy.html"
    }
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").and_then(|l| l.local_addr()).map(|a| a.port()).unwrap_or(8798)
}

/// 8888 when nothing listens there yet, otherwise a free port
fn proxy_port() -> u16 {
    if TcpListener::bind(("127.0.0.1", PROXY_PORT)).is_ok() {
        PROXY_PORT
    } else {
        free_port()
    }
}

/// Whether the user already gave this option on the app's command line (`--port 9090` or `--port=9090`)
fn has_option(args: &[String], name: &str) -> bool {
    args.iter().any(|a| a == name || a.starts_with(&format!("{name}=")))
}

fn main() {
    let app = tauri::Builder::default()
        .plugin(tauri_plugin_shell::init())
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_dialog::init())
        .setup(|app| {
            let handle = app.handle().clone();
            let window = WebviewWindowBuilder::new(app, "main", WebviewUrl::App("loading.html".into()))
                .title("Proxy Explorer")
                // dark before the page paints (WebKitGTK otherwise shows white on a light desktop)
                .background_color(tauri::webview::Color(10, 10, 10, 255))
                .inner_size(1440.0, 900.0)
                .min_inner_size(900.0, 600.0)
                .on_navigation(move |url| {
                    if is_app_url(url) {
                        return true;
                    }
                    // Links out of the app (documentation, GitHub) open in the browser
                    if matches!(url.scheme(), "http" | "https") {
                        let _ = handle.opener().open_url(url.as_str(), None::<&str>);
                    }
                    false
                })
                .build()?;

            let mut args: Vec<String> = std::env::args().skip(1).filter(|a| !a.starts_with("-psn_")).collect();
            if !has_option(&args, "--port") {
                args.extend(["--port".to_string(), proxy_port().to_string()]);
            }
            if !has_option(&args, "--api-port") {
                args.extend(["--api-port".to_string(), free_port().to_string()]);
            }
            args.extend(
                ["--no-default-origin", "--origin", "tauri://localhost", "--origin", "http://tauri.localhost", "--exit-on-stdin-eof"]
                    .map(String::from),
            );
            let (mut rx, child) = app.shell().sidecar("proxy-bridge")?.args(args).spawn()?;
            app.manage(Bridge(Mutex::new(Some(child))));

            let handle = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                let mut log: Vec<String> = Vec::new();
                let mut connected = false;
                while let Some(event) = rx.recv().await {
                    match event {
                        CommandEvent::Stdout(line) | CommandEvent::Stderr(line) => {
                            let line = String::from_utf8_lossy(&line).trim_end().to_string();
                            println!("bridge | {line}");
                            if !connected {
                                if let Some(i) = line.find("#bridge=") {
                                    if let Ok(url) = window.url().and_then(|u| {
                                        u.join(&format!("/{}{}", page(), &line[i..])).map_err(|e| tauri::Error::Anyhow(e.into()))
                                    }) {
                                        connected = window.navigate(url).is_ok();
                                    }
                                }
                            }
                            log.push(line);
                            if log.len() > 40 {
                                log.remove(0);
                            }
                        }
                        CommandEvent::Terminated(status) => {
                            if !connected {
                                // No bridge: open the page anyway (its demo works without one) and say why
                                if let Ok(url) = window.url().and_then(|u| {
                                    u.join(&format!("/{}", page())).map_err(|e| tauri::Error::Anyhow(e.into()))
                                }) {
                                    let _ = window.navigate(url);
                                }
                                handle
                                    .dialog()
                                    .message(format!(
                                        "The bridge stopped (exit code {:?}).\n\n{}\n\nIf the proxy port is taken, start the app with another one, e.g.:\n\
                                         open -a \"Proxy Explorer\" --args --port 9090\n\n\
                                         If the bridge refuses its certificate authority's key (readable by others), fix the permissions \
                                         of ~/.config/proxy-explorer/ca-key.pem (chmod 600) or delete the authority with --remove-ca.",
                                        status.code,
                                        log.join("\n")
                                    ))
                                    .kind(MessageDialogKind::Error)
                                    .title("Proxy Explorer")
                                    .show(|_| {});
                            }
                            break;
                        }
                        _ => {}
                    }
                }
            });
            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("error while building the app");

    app.run(|handle, event| {
        if let RunEvent::Exit = event {
            if let Some(child) = handle.try_state::<Bridge>().and_then(|b| b.0.lock().ok().and_then(|mut c| c.take())) {
                let _ = child.kill();
            }
        }
    });
}
