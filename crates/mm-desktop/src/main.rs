//! Launches the Mesh Mail desktop app.

// Hide the console window on Windows release builds.
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

use std::sync::Mutex;

use mm_desktop::vault::DesktopVault;
use mm_desktop::{App, SyncMode, demo};

fn main() -> iced::Result {
    let data_dir = demo::data_dir();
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
    let (client, _node) = match demo::open_demo(&data_dir, &vault) {
        Ok(opened) => opened,
        Err(e) => {
            eprintln!(
                "Mesh Mail could not open its mailbox in {}: {e}",
                data_dir.display()
            );
            std::process::exit(1);
        }
    };
    let app = Mutex::new(Some(App::new(
        client,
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
