//! Launches the Mesh Mail desktop app.

// Hide the console window on Windows release builds.
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

use mm_desktop::App;

fn main() -> iced::Result {
    iced::application(App::new, App::update, App::view)
        .title(mm_desktop::TITLE)
        .window_size((480.0, 320.0))
        .centered()
        .run()
}
