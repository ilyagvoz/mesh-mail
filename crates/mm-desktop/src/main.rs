//! Launches the Mesh Mail desktop app.

// Hide the console window on Windows release builds.
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

use std::sync::Mutex;

use mm_desktop::vault::DesktopVault;
use mm_desktop::{App, SyncMode, demo};

fn main() -> iced::Result {
    let data_dir = demo::data_dir();
    // One copy at a time: two would race to create the database key.
    let _instance = match single_instance(&data_dir) {
        Ok(lock) => lock,
        Err(why) => {
            eprintln!("{why}");
            std::process::exit(1);
        }
    };
    let vault = DesktopVault::new(data_dir.join("keys"));
    let mut notices = vec![
        "Demo: a built-in test server stands in for the mesh, and test crypto (no real \
         encryption of mail in transit) until the network and crypto layers land. Your \
         local mailbox database is encrypted."
            .to_owned(),
    ];
    if !vault.uses_keychain() {
        notices.push(format!(
            "No system keychain is running, so the database key is kept in a private file in {}.",
            data_dir.join("keys").display()
        ));
    }
    let opened = demo::open_demo(&data_dir, &vault).and_then(|(client, node)| {
        let sync_client = demo::open_client(&data_dir, &vault, &node)?;
        Ok((client, sync_client, node))
    });
    let (client, sync_client, _node) = match opened {
        Ok(opened) => opened,
        Err(e) => {
            eprintln!(
                "Mesh Mail could not open its mailbox in {}: {e}",
                data_dir.display()
            );
            std::process::exit(1);
        }
    };
    let app = Mutex::new(Some(App::with_sync_client(
        client,
        sync_client,
        SyncMode::Background,
        Some(notices.join(" ")),
    )));
    let boot = move || {
        let app = app
            .lock()
            .ok()
            .and_then(|mut a| a.take())
            .expect("the app boots once");
        let start = iced::Task::done(mm_desktop::Message::SyncNow);
        (app, start)
    };
    iced::application(boot, App::update, App::view)
        .title(mm_desktop::TITLE)
        .subscription(App::subscription)
        .window_size((1180.0, 740.0))
        .centered()
        .run()
}

/// Holds a lock file in `data_dir` for as long as the app runs.
fn single_instance(data_dir: &std::path::Path) -> Result<std::fs::File, String> {
    std::fs::create_dir_all(data_dir)
        .map_err(|e| format!("Mesh Mail cannot use {}: {e}", data_dir.display()))?;
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(data_dir.join("app.lock"))
        .map_err(|e| format!("Mesh Mail cannot create its lock file: {e}"))?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(std::fs::TryLockError::WouldBlock) => {
            Err("Mesh Mail is already running for this user.".into())
        }
        Err(std::fs::TryLockError::Error(e)) => {
            Err(format!("Mesh Mail cannot lock its data folder: {e}"))
        }
    }
}
