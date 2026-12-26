//! The keys of this computer, for the machine.

use eframe::UserEvent;
use espcrypt_ui::screen::{Vnc, keys};
use parking_lot::Mutex;
use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use winit::application::ApplicationHandler;
use winit::event::{DeviceEvent, DeviceId, KeyEvent, StartCause, WindowEvent};
use winit::event_loop::ActiveEventLoop;
use winit::keyboard::{Key, KeyLocation, PhysicalKey};
use winit::window::WindowId;

#[derive(Default)]
pub struct Keys {
    pub to: Mutex<Option<Arc<Vnc>>>,
    held: Mutex<BTreeSet<u16>>,
    /// Ctrl+Alt+Enter was pressed.
    pub toggle: AtomicBool,
}

impl Keys {
    /// False when there is no machine to give it to.
    pub fn press(&self, scan: u16, typed: u32, down: bool) -> bool {
        let to = self.to.lock();
        let Some(vnc) = &*to else { return false };
        let mut held = self.held.lock();
        if down {
            let any = |l: [&str; 2]| l.iter().filter_map(|c| keys::scan(c)).any(|c| held.contains(&c));
            if Some(scan) == keys::scan("Enter") && any(["ControlLeft", "ControlRight"]) && any(["AltLeft", "AltRight"]) {
                self.toggle.store(true, SeqCst);
                return true;
            }
            held.insert(scan);
        } else if !held.remove(&scan) {
            // It went down before the machine had the keys.
            return true;
        }
        vnc.key(scan, typed, down);
        true
    }

    /// Lifts every key: the machine would keep them down.
    pub fn release(&self) {
        let held = std::mem::take(&mut *self.held.lock());
        if let Some(vnc) = &*self.to.lock() {
            for k in held {
                vnc.key(k, 0, false);
            }
        }
    }

    fn event(&self, e: &KeyEvent) -> bool {
        let PhysicalKey::Code(code) = e.physical_key else { return false };
        let name = format!("{code:?}").replace("Super", "Meta");
        let Some(scan) = keys::scan(&name) else { return false };
        let typed = match &e.logical_key {
            Key::Character(c) if e.location == KeyLocation::Numpad => keys::numpad(c),
            // QEMU sees at the letters whether Caps Lock is on.
            Key::Character(c) => c.chars().next().filter(char::is_ascii_alphabetic).map_or(0, u32::from),
            _ => 0,
        };
        self.press(scan, typed, e.state.is_pressed())
    }
}

/// Takes the keys out of what the window hears: the pages do not know the right
/// Ctrl from the left one.
pub struct Listener<'a> {
    pub inner: eframe::EframeWinitApplication<'a>,
    pub keys: Arc<Keys>,
}

impl ApplicationHandler<UserEvent> for Listener<'_> {
    fn window_event(&mut self, l: &ActiveEventLoop, id: WindowId, e: WindowEvent) {
        match &e {
            WindowEvent::KeyboardInput { event, .. } => {
                if self.keys.event(event) {
                    if self.keys.toggle.load(SeqCst) {
                        // The window has to look at it.
                        self.inner.window_event(l, id, WindowEvent::RedrawRequested);
                    }
                    return;
                }
            }
            WindowEvent::Focused(false) => self.keys.release(),
            _ => {}
        }
        self.inner.window_event(l, id, e);
    }

    fn resumed(&mut self, l: &ActiveEventLoop) {
        self.inner.resumed(l);
    }

    fn new_events(&mut self, l: &ActiveEventLoop, cause: StartCause) {
        self.inner.new_events(l, cause);
    }

    fn user_event(&mut self, l: &ActiveEventLoop, e: UserEvent) {
        self.inner.user_event(l, e);
    }

    fn device_event(&mut self, l: &ActiveEventLoop, id: DeviceId, e: DeviceEvent) {
        self.inner.device_event(l, id, e);
    }

    fn about_to_wait(&mut self, l: &ActiveEventLoop) {
        self.inner.about_to_wait(l);
    }

    fn suspended(&mut self, l: &ActiveEventLoop) {
        self.inner.suspended(l);
    }

    fn exiting(&mut self, l: &ActiveEventLoop) {
        self.keys.release();
        self.inner.exiting(l);
    }

    fn memory_warning(&mut self, l: &ActiveEventLoop) {
        self.inner.memory_warning(l);
    }
}
