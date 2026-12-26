//! espcrypt --web: the pages of the app in a browser. They are drawn here,
//! without a window; a small page in the browser shows them and sends back what
//! the user does.

mod address;
mod browser;
mod certificate;
mod files;
mod http;
mod hub;
mod look;
mod scene;
mod screen;
mod server;
mod socket;
mod wire;

pub use browser::Browser;

use anyhow::{Result, bail};
use espcrypt_core::app::App;
use espcrypt_core::{apart, server as servers};
use espcrypt_ui::{Desk, Screens};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;

/// The pages at an address, for as long as it lives.
pub struct Web {
    pub browser: Arc<Browser>,
    server: Arc<server::Server>,
    print: Option<String>,
    _only: address::Only,
}

impl Web {
    pub fn open(at: SocketAddr) -> Result<(Web, std::net::TcpListener)> {
        let only = address::only_one()?;
        let l = address::listen(at)?;
        let at = l.local_addr()?;
        let (tls, print) = if at.ip().is_loopback() { (None, None) } else { certificate::get().map(|(c, p)| (Some(c), Some(p)))? };
        let browser = Browser::new(hub::Hub::new())?;
        let server = server::Server::new(at, tls, browser.clone());
        Ok((Web { browser, server, print, _only: only }, l))
    }

    /// What to open in the browser.
    pub fn links(&self) -> Vec<String> {
        let at = self.server.at;
        let scheme = if self.print.is_some() { "https" } else { "http" };
        address::hosts(at.ip()).into_iter().map(|h| format!("{scheme}://{}/#key={}", SocketAddr::new(h, at.port()), self.server.key)).collect()
    }

    /// Shows the pages until stop is called.
    pub fn run(&self, l: std::net::TcpListener, desk: &Desk, make: impl FnOnce(Desk, &egui::Context) -> Screens) {
        self.browser.begin(desk.clone());
        self.server.start(l);
        look::run(&self.browser, desk, make);
        // Lets the one that waits for connections see that it is over.
        let mut at = self.server.at;
        if at.ip().is_unspecified() {
            at.set_ip(if at.is_ipv4() { std::net::Ipv4Addr::LOCALHOST.into() } else { std::net::Ipv6Addr::LOCALHOST.into() });
        }
        let _ = TcpStream::connect_timeout(&at, std::time::Duration::from_secs(1));
    }

    fn say(&self) {
        println!("espcrypt runs in the browser. Open this link; the key in it is new at every start:\n");
        self.links().iter().for_each(|l| println!("  {l}"));
        println!();
        if let Some(p) = &self.print {
            println!("Careful: other people on this network can reach this address. Give the link to nobody:");
            println!("who has it controls your vaults and passwords.\n");
            println!("The browser warns once, because espcrypt made the certificate itself. Compare its");
            println!("SHA-256 fingerprint before you go on:\n\n  {p}\n");
        }
        println!("Ctrl+C locks everything and stops.");
    }
}

impl Drop for Web {
    fn drop(&mut self) {
        self.browser.files.close();
    }
}

pub fn stop(b: &Browser) {
    b.hub.end();
    b.refuse_all();
}

/// Shows the pages of the app in a browser until Ctrl+C.
pub fn run(args: &[String]) -> Result<()> {
    if args.len() > 1 {
        bail!("usage: espcrypt --web [port | address:port]");
    }
    let at = address::read(args.first().map_or("", String::as_str))?;
    let (web, l) = Web::open(at)?;
    let app = App::new(web.browser.clone(), true);
    let desk = Desk::new(app.clone(), true, false);
    if let Err(e) = servers::guard() {
        app.log("warn", format!("Open vaults stay open when espcrypt stops by accident: {e:#}"));
    }
    let b = web.browser.clone();
    apart::on_stop(move || stop(&b));
    app.start();
    web.say();
    web.run(l, &desk, |desk, ctx| Screens::new(desk, ctx));
    app.stop();
    println!("Locked and stopped.");
    Ok(())
}
