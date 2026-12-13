mod style;
mod widgets;
mod window;

use gtk4::gdk;
use gtk4::glib;
use gtk4::prelude::*;
use libadwaita as adw;
use std::env;
use std::path::PathBuf;
use std::time::Duration;

fn main() -> glib::ExitCode {
    // Check optional `--screenshot-tour <dir>` flag for automated headless visual QA
    let raw_args: Vec<String> = env::args().collect();
    let mut tour_dir: Option<PathBuf> = None;
    let mut gtk_args: Vec<String> = Vec::new();
    let mut i = 0;
    while i < raw_args.len() {
        if raw_args[i] == "--screenshot-tour" {
            if let Some(dir) = raw_args.get(i + 1) {
                tour_dir = Some(PathBuf::from(dir));
                i += 2;
                continue;
            }
        }
        gtk_args.push(raw_args[i].clone());
        i += 1;
    }

    let app = adw::Application::builder()
        .application_id("org.omarchy.OmaCleaner")
        .build();

    app.connect_startup(|_| {
        adw::StyleManager::default().set_color_scheme(adw::ColorScheme::ForceDark);
    });

    app.connect_activate(move |app| {
        let provider = gtk4::CssProvider::new();
        if let Some(display) = gdk::Display::default() {
            gtk4::style_context_add_provider_for_display(
                &display,
                &provider,
                gtk4::STYLE_PROVIDER_PRIORITY_APPLICATION,
            );
        }

        let ui = window::OmaCleanerApp::build(app, provider);
        ui.window.present();

        if let Some(ref out_dir) = tour_dir {
            let _ = std::fs::create_dir_all(out_dir);
            let ui_ref = ui.clone();
            let app_ref = app.clone();
            let dir_clone = out_dir.clone();
            let step = std::rc::Rc::new(std::cell::RefCell::new(0usize));

            glib::timeout_add_local(Duration::from_millis(1200), move || {
                let current = *step.borrow();
                let pages = [
                    (0, "01_dashboard.png"),
                    (1, "02_smart_cleanup.png"),
                    (2, "03_antivirus_security.png"),
                    (3, "04_disk_analyzer.png"),
                    (4, "05_auto_maintenance.png"),
                    (5, "06_startup_services.png"),
                    (6, "07_cleanup_history.png"),
                ];

                if current < pages.len() {
                    let (idx, filename) = pages[current];
                    ui_ref.select_page(idx);
                    let win_snap = ui_ref.window.clone();
                    let target = dir_clone.join(filename);
                    glib::timeout_add_local_once(Duration::from_millis(750), move || {
                        window::save_window_png(&win_snap, &target);
                    });
                    *step.borrow_mut() += 1;
                    glib::ControlFlow::Continue
                } else {
                    app_ref.quit();
                    glib::ControlFlow::Break
                }
            });
        }
    });

    app.run_with_args(&gtk_args)
}
