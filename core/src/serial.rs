//! A serial port whose reads and writes never block for ever.

use anyhow::{Result, anyhow, bail};
use serialport::{ClearBuffer, SerialPort};
use std::io::{self, Read, Write};
use std::time::{Duration, Instant};

pub struct Port {
    port: Box<dyn SerialPort>,
    waits: Duration,
}

/// The board does not take what is written to it.
#[derive(Debug, thiserror::Error)]
#[error("serial write timed out")]
pub struct WriteTimeout;

impl Port {
    /// Opens a port without touching the lines that restart a board, or with
    /// DTR up for firmware that waits for it.
    pub fn open(name: &str, dtr: bool) -> Result<Port, serialport::Error> {
        Port::open_at(name, dtr, 115_200)
    }

    pub fn open_at(name: &str, dtr: bool, baud: u32) -> Result<Port, serialport::Error> {
        let new = serialport::new(name, baud).timeout(Duration::from_millis(100));
        // macOS and Linux put DTR and RTS up when they open a port. RTS has to
        // go down first: RTS alone restarts an ESP32 on its own USB port.
        let new = if dtr || cfg!(windows) { new.dtr_on_open(dtr) } else { new.preserve_dtr_on_open() };
        let mut port = new.open()?;
        if !dtr {
            let _ = port.write_request_to_send(false);
            let _ = port.write_data_terminal_ready(false);
        }
        Ok(Port { port, waits: Duration::from_millis(100) })
    }

    fn wait(&mut self, t: Duration) {
        let t = t.max(Duration::from_millis(1));
        if t != self.waits && self.port.set_timeout(t).is_ok() {
            self.waits = t;
        }
    }

    pub fn write_all(&mut self, mut b: &[u8], timeout: Duration) -> Result<()> {
        let end = Instant::now() + timeout;
        while !b.is_empty() {
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                let _ = self.port.clear(ClearBuffer::Output);
                return Err(WriteTimeout.into());
            }
            self.wait(left);
            match self.port.write(b) {
                Ok(0) if left < Duration::from_millis(2) => bail!("serial write accepted no data"),
                Ok(n) => b = &b[n..],
                Err(e) if e.kind() == io::ErrorKind::TimedOut || e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }

    /// Reads what there is within the timeout; nothing is no error.
    pub fn read(&mut self, buf: &mut [u8], timeout: Duration) -> io::Result<usize> {
        self.wait(timeout);
        match self.port.read(buf) {
            Err(e) if e.kind() == io::ErrorKind::TimedOut || e.kind() == io::ErrorKind::Interrupted => Ok(0),
            other => other,
        }
    }

    pub fn dtr(&mut self, on: bool) {
        let _ = self.port.write_data_terminal_ready(on);
    }

    pub fn rts(&mut self, on: bool) {
        let _ = self.port.write_request_to_send(on);
    }

    pub fn forget_input(&mut self) {
        let _ = self.port.clear(ClearBuffer::Input);
    }

    pub fn set_baud(&mut self, baud: u32) -> Result<()> {
        self.port.set_baud_rate(baud).map_err(|e| anyhow!(e))
    }
}

/// Another program has the port.
pub fn busy(e: &serialport::Error) -> bool {
    let t = e.to_string().to_lowercase();
    matches!(e.kind(), serialport::ErrorKind::Io(io::ErrorKind::PermissionDenied))
        || ["denied", "busy", "in use", "toegang"].iter().any(|p| t.contains(p))
}
