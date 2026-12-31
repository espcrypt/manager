//! The encrypted session with a board over the air.

use super::LineConn;
use espcrypt_shared::air::{Cipher, Hello};
use anyhow::Result;
use std::time::Duration;

pub use espcrypt_shared::air::{Pairing, pairing_code};

pub struct Session {
    conn: Box<dyn LineConn>,
    cipher: Cipher,
}

impl Session {
    pub fn handshake(mut c: Box<dyn LineConn>, p: &Pairing, timeout: Duration) -> Result<Session> {
        let (hello, line) = Hello::new(p)?;
        c.write_line(&line)?;
        let (cipher, line) = hello.answer(&c.read_line(timeout)?)?;
        c.write_line(&line)?;
        cipher.ready(&c.read_line(timeout)?)?;
        Ok(Session { conn: c, cipher })
    }

    /// Something that ends the connection from another thread.
    pub fn closer(&self) -> Box<dyn Fn() + Send + Sync> {
        self.conn.closer()
    }
}

impl LineConn for Session {
    fn write_line(&mut self, plain: &[u8]) -> Result<()> {
        let line = self.cipher.seal(plain)?;
        self.conn.write_line(&line)
    }

    fn read_line(&mut self, timeout: Duration) -> Result<Vec<u8>> {
        let line = self.conn.read_line(timeout)?;
        self.cipher.open(&line)
    }

    fn closer(&self) -> Box<dyn Fn() + Send + Sync> {
        self.conn.closer()
    }
}
