//! The registry of Windows.

use crate::util::wide;
use anyhow::{Result, bail};
use std::ptr::{null, null_mut};
use windows_sys::Win32::System::Registry::*;

pub use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER as USER, HKEY_LOCAL_MACHINE as COMPUTER};

pub struct Key(HKEY);

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: the key is ours.
        unsafe { RegCloseKey(self.0) };
    }
}

fn check(code: u32) -> Result<()> {
    if code != 0 {
        bail!("{}", std::io::Error::from_raw_os_error(code as i32));
    }
    Ok(())
}

impl Key {
    /// Takes over a key that Windows opened.
    ///
    /// # Safety
    /// It must be an open key that nothing else closes.
    pub unsafe fn from_raw(k: HKEY) -> Key {
        Key(k)
    }

    fn open_as(root: HKEY, path: &str, rights: REG_SAM_FLAGS) -> Option<Key> {
        let mut k = null_mut();
        // SAFETY: the path ends with a zero.
        let r = unsafe { RegOpenKeyExW(root, wide(path).as_ptr(), 0, rights, &mut k) };
        (r == 0).then_some(Key(k))
    }

    pub fn open(root: HKEY, path: &str) -> Option<Key> {
        Key::open_as(root, path, KEY_READ)
    }

    pub fn change(root: HKEY, path: &str) -> Option<Key> {
        Key::open_as(root, path, KEY_READ | KEY_SET_VALUE)
    }

    pub fn create(root: HKEY, path: &str) -> Result<Key> {
        let mut k = null_mut();
        // SAFETY: the path ends with a zero.
        check(unsafe { RegCreateKeyExW(root, wide(path).as_ptr(), 0, null(), 0, KEY_READ | KEY_WRITE, null(), &mut k, null_mut()) })?;
        Ok(Key(k))
    }

    fn read(&self, name: &str) -> Option<(u32, Vec<u8>)> {
        let (name, mut kind, mut n) = (wide(name), 0, 0);
        let mut b = Vec::new();
        // SAFETY: the sizes are those of the buffer.
        unsafe {
            if RegQueryValueExW(self.0, name.as_ptr(), null(), &mut kind, null_mut(), &mut n) != 0 {
                return None;
            }
            b.resize(n as usize, 0);
            if RegQueryValueExW(self.0, name.as_ptr(), null(), &mut kind, b.as_mut_ptr(), &mut n) != 0 {
                return None;
            }
        }
        b.truncate(n as usize);
        Some((kind, b))
    }

    /// The texts of a value with one or more of them.
    pub fn strings(&self, name: &str) -> Vec<String> {
        match self.read(name) {
            Some((REG_SZ | REG_EXPAND_SZ | REG_MULTI_SZ, b)) => texts(&b),
            _ => vec![],
        }
    }

    /// The text of a value, or an empty one.
    pub fn string(&self, name: &str) -> String {
        self.strings(name).into_iter().next().unwrap_or_default()
    }

    pub fn number(&self, name: &str) -> Option<u32> {
        match self.read(name) {
            Some((REG_DWORD, b)) => Some(u32::from_le_bytes(b.try_into().ok()?)),
            _ => None,
        }
    }

    fn write(&self, name: &str, kind: u32, data: &[u8]) -> Result<()> {
        // SAFETY: the size is that of the data.
        check(unsafe { RegSetValueExW(self.0, wide(name).as_ptr(), 0, kind, data.as_ptr(), data.len() as u32) })
    }

    pub fn set(&self, name: &str, text: &str) -> Result<()> {
        self.write(name, REG_SZ, &bytes(&wide(text)))
    }

    pub fn set_strings(&self, name: &str, list: &[&str]) -> Result<()> {
        let mut all: Vec<u16> = list.iter().flat_map(wide).collect();
        all.push(0);
        self.write(name, REG_MULTI_SZ, &bytes(&all))
    }

    pub fn set_number(&self, name: &str, n: u32) -> Result<()> {
        self.write(name, REG_DWORD, &n.to_le_bytes())
    }

    pub fn delete(&self, name: &str) {
        // SAFETY: the name ends with a zero.
        unsafe { RegDeleteValueW(self.0, wide(name).as_ptr()) };
    }

    /// The names of the keys in this one.
    pub fn keys(&self) -> Vec<String> {
        let mut out = Vec::new();
        loop {
            let (mut b, mut n) = ([0u16; 256], 256);
            // SAFETY: the size is that of the buffer.
            let r = unsafe { RegEnumKeyExW(self.0, out.len() as u32, b.as_mut_ptr(), &mut n, null(), null_mut(), null_mut(), null_mut()) };
            if r != 0 {
                return out;
            }
            out.push(String::from_utf16_lossy(&b[..n as usize]));
        }
    }
}

/// Deletes a key with everything in it.
pub fn delete_tree(root: HKEY, path: &str) {
    // SAFETY: the path ends with a zero.
    unsafe { RegDeleteTreeW(root, wide(path).as_ptr()) };
}

fn bytes(w: &[u16]) -> Vec<u8> {
    w.iter().flat_map(|c| c.to_le_bytes()).collect()
}

/// Texts that each end with a zero.
pub fn texts(b: &[u8]) -> Vec<String> {
    let w: Vec<u16> = b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    w.split(|c| *c == 0).filter(|s| !s.is_empty()).map(String::from_utf16_lossy).collect()
}
