//! A connection with a browser, with or without TLS. One thread reads from it
//! while others write.

use parking_lot::Mutex;
use rustls::{ServerConfig, ServerConnection};
use std::io::{self, ErrorKind, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::sync::Arc;
use std::time::Duration;

struct Tls {
    now: Mutex<ServerConnection>,
    /// What goes out has to stay in order.
    out: Mutex<()>,
}

pub struct Wire {
    tcp: TcpStream,
    tls: Option<Tls>,
}

fn broken(e: rustls::Error) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, e)
}

impl Wire {
    pub fn new(tcp: TcpStream, tls: Option<&Arc<ServerConfig>>) -> io::Result<Wire> {
        tcp.set_nodelay(true)?;
        tcp.set_write_timeout(Some(Duration::from_secs(30)))?;
        let tls = match tls {
            None => None,
            Some(c) => Some(Tls { now: Mutex::new(ServerConnection::new(c.clone()).map_err(broken)?), out: Mutex::default() }),
        };
        Ok(Wire { tcp, tls })
    }

    /// How long a read waits.
    pub fn patience(&self, d: Duration) {
        let _ = self.tcp.set_read_timeout(Some(d));
    }

    pub fn read(&self, to: &mut [u8]) -> io::Result<usize> {
        let Some(t) = &self.tls else { return (&self.tcp).read(to) };
        let mut raw = vec![0; 17 << 10];
        loop {
            match t.now.lock().reader().read(to) {
                Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                r => return r,
            }
            let n = (&self.tcp).read(&mut raw)?;
            {
                let mut c = t.now.lock();
                let mut left = &raw[..n];
                loop {
                    c.read_tls(&mut left)?;
                    c.process_new_packets().map_err(broken)?;
                    if left.is_empty() {
                        break;
                    }
                }
            }
            self.pass(t, &[])?;
            if n == 0 {
                return Ok(0);
            }
        }
    }

    fn pass(&self, t: &Tls, data: &[u8]) -> io::Result<()> {
        let _turn = t.out.lock();
        let mut out = Vec::with_capacity(data.len() + 1024);
        {
            let mut c = t.now.lock();
            c.writer().write_all(data)?;
            while c.wants_write() {
                c.write_tls(&mut out)?;
            }
        }
        (&self.tcp).write_all(&out)
    }

    pub fn write(&self, data: &[u8]) -> io::Result<()> {
        match &self.tls {
            None => (&self.tcp).write_all(data),
            // It keeps no more than 64 KB at once.
            Some(t) => data.chunks(32 << 10).try_for_each(|part| self.pass(t, part)),
        }
    }

    /// Says that nothing more comes.
    pub fn done(&self) {
        if let Some(t) = &self.tls {
            t.now.lock().send_close_notify();
            let _ = self.pass(t, &[]);
        }
        let _ = self.tcp.shutdown(Shutdown::Write);
        // Closing with something unread would make the browser lose the answer.
        self.patience(Duration::from_millis(300));
        let mut rest = [0; 4096];
        for _ in 0..64 {
            if !matches!((&self.tcp).read(&mut rest), Ok(n) if n > 0) {
                break;
            }
        }
    }

    pub fn end(&self) {
        let _ = self.tcp.shutdown(Shutdown::Both);
    }
}
