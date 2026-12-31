//! What the SSH library asks of ring, with the ciphers that the rest of
//! espcrypt uses as well. Only for a browser.

pub mod error {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Unspecified;

    impl std::fmt::Display for Unspecified {
        fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("the data is not right")
        }
    }

    impl std::error::Error for Unspecified {}
}

pub mod aead;
