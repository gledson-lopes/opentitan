#![no_std]

pub const DIGEST_LEN: usize = 32;
pub const SIG_LEN: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WalletError {
    InvalidAccount,
    NonceMismatch,
    SigningFailed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignRequest {
    pub account_id: u32,
    pub nonce: u64,
    pub digest: [u8; DIGEST_LEN],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignResponse {
    pub account_id: u32,
    pub nonce: u64,
    pub signature: [u8; SIG_LEN],
}

pub trait Signer {
    fn sign(&mut self, req: &SignRequest) -> Result<SignResponse, WalletError>;
}

pub struct WalletCore<S: Signer> {
    expected_nonce: u64,
    signer: S,
}

impl<S: Signer> WalletCore<S> {
    pub const fn new(initial_nonce: u64, signer: S) -> Self {
        Self {
            expected_nonce: initial_nonce,
            signer,
        }
    }

    pub const fn expected_nonce(&self) -> u64 {
        self.expected_nonce
    }

    pub fn handle_sign_request(&mut self, req: &SignRequest) -> Result<SignResponse, WalletError> {
        if req.account_id == 0 {
            return Err(WalletError::InvalidAccount);
        }
        if req.nonce != self.expected_nonce {
            return Err(WalletError::NonceMismatch);
        }

        let resp = self.signer.sign(req).map_err(|_| WalletError::SigningFailed)?;
        self.expected_nonce = self.expected_nonce.saturating_add(1);
        Ok(resp)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct XorStubSigner {
        tag: [u8; SIG_LEN],
    }

    impl Signer for XorStubSigner {
        fn sign(&mut self, req: &SignRequest) -> Result<SignResponse, WalletError> {
            let mut signature = [0u8; SIG_LEN];
            for ((dst, &d), &t) in signature
                .iter_mut()
                .zip(req.digest.iter())
                .zip(self.tag.iter())
            {
                *dst = d ^ t;
            }
            Ok(SignResponse {
                account_id: req.account_id,
                nonce: req.nonce,
                signature,
            })
        }
    }

    #[test]
    fn signs_valid_request_and_advances_nonce() {
        let mut wallet = WalletCore::new(
            1,
            XorStubSigner {
                tag: [0xA5; SIG_LEN],
            },
        );
        let req = SignRequest {
            account_id: 1,
            nonce: 1,
            digest: [0x11; DIGEST_LEN],
        };

        let resp = wallet.handle_sign_request(&req).expect("valid request should sign");
        assert_eq!(resp.account_id, 1);
        assert_eq!(resp.nonce, 1);
        assert_eq!(resp.signature[0], 0x11 ^ 0xA5);
        assert_eq!(wallet.expected_nonce(), 2);
    }

    #[test]
    fn rejects_invalid_account_and_stale_nonce() {
        let mut wallet = WalletCore::new(
            1,
            XorStubSigner {
                tag: [0xA5; SIG_LEN],
            },
        );

        let bad_acct = SignRequest {
            account_id: 0,
            nonce: 1,
            digest: [0x00; DIGEST_LEN],
        };
        assert_eq!(
            wallet.handle_sign_request(&bad_acct),
            Err(WalletError::InvalidAccount)
        );
        assert_eq!(wallet.expected_nonce(), 1);

        let bad_nonce = SignRequest {
            account_id: 1,
            nonce: 99,
            digest: [0x00; DIGEST_LEN],
        };
        assert_eq!(
            wallet.handle_sign_request(&bad_nonce),
            Err(WalletError::NonceMismatch)
        );
        assert_eq!(wallet.expected_nonce(), 1);
    }
}
