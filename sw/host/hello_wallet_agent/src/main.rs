use std::collections::VecDeque;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};

use wallet_core::{Signer, SignRequest, SignResponse, WalletCore, WalletError, DIGEST_LEN, SIG_LEN};

pub const REQ_FRAME_LEN: usize = 4 + 8 + DIGEST_LEN;
pub const RESP_FRAME_LEN: usize = 4 + 8 + SIG_LEN;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentError {
    InvalidFrame,
    Wallet(WalletError),
}

impl fmt::Display for AgentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidFrame => write!(f, "invalid wire frame"),
            Self::Wallet(err) => write!(f, "wallet error: {:?}", err),
        }
    }
}

impl From<WalletError> for AgentError {
    fn from(err: WalletError) -> Self {
        Self::Wallet(err)
    }
}

pub fn encode_request_frame(req: &SignRequest) -> [u8; REQ_FRAME_LEN] {
    let mut out = [0u8; REQ_FRAME_LEN];
    out[0..4].copy_from_slice(&req.account_id.to_le_bytes());
    out[4..12].copy_from_slice(&req.nonce.to_le_bytes());
    out[12..12 + DIGEST_LEN].copy_from_slice(&req.digest);
    out
}

pub fn decode_request_frame(buf: &[u8]) -> Result<SignRequest, AgentError> {
    if buf.len() != REQ_FRAME_LEN {
        return Err(AgentError::InvalidFrame);
    }
    let account_id = u32::from_le_bytes(buf[0..4].try_into().map_err(|_| AgentError::InvalidFrame)?);
    let nonce = u64::from_le_bytes(buf[4..12].try_into().map_err(|_| AgentError::InvalidFrame)?);
    let mut digest = [0u8; DIGEST_LEN];
    digest.copy_from_slice(&buf[12..12 + DIGEST_LEN]);
    Ok(SignRequest {
        account_id,
        nonce,
        digest,
    })
}

pub fn encode_response_frame(resp: &SignResponse) -> [u8; RESP_FRAME_LEN] {
    let mut out = [0u8; RESP_FRAME_LEN];
    out[0..4].copy_from_slice(&resp.account_id.to_le_bytes());
    out[4..12].copy_from_slice(&resp.nonce.to_le_bytes());
    out[12..12 + SIG_LEN].copy_from_slice(&resp.signature);
    out
}

pub fn decode_response_frame(buf: &[u8]) -> Result<SignResponse, AgentError> {
    if buf.len() != RESP_FRAME_LEN {
        return Err(AgentError::InvalidFrame);
    }
    let account_id = u32::from_le_bytes(buf[0..4].try_into().map_err(|_| AgentError::InvalidFrame)?);
    let nonce = u64::from_le_bytes(buf[4..12].try_into().map_err(|_| AgentError::InvalidFrame)?);
    let mut signature = [0u8; SIG_LEN];
    signature.copy_from_slice(&buf[12..12 + SIG_LEN]);
    Ok(SignResponse {
        account_id,
        nonce,
        signature,
    })
}

pub trait AsyncWalletTransport {
    fn send_request<'a>(
        &'a mut self,
        req: &'a SignRequest,
    ) -> Pin<Box<dyn Future<Output = Result<SignResponse, AgentError>> + 'a>>;
}

pub struct CoreChannelTransport<S: Signer> {
    core: WalletCore<S>,
}

impl<S: Signer> CoreChannelTransport<S> {
    pub const fn new(initial_nonce: u64, signer: S) -> Self {
        Self {
            core: WalletCore::new(initial_nonce, signer),
        }
    }
}

impl<S: Signer> AsyncWalletTransport for CoreChannelTransport<S> {
    fn send_request<'a>(
        &'a mut self,
        req: &'a SignRequest,
    ) -> Pin<Box<dyn Future<Output = Result<SignResponse, AgentError>> + 'a>> {
        let encoded = encode_request_frame(req);
        Box::pin(async move {
            let decoded = decode_request_frame(&encoded)?;
            let resp = self.core.handle_sign_request(&decoded)?;
            let wire_resp = encode_response_frame(&resp);
            decode_response_frame(&wire_resp)
        })
    }
}

pub struct StubDeviceSigner {
    pub counter: u8,
}

impl Signer for StubDeviceSigner {
    fn sign(&mut self, req: &SignRequest) -> Result<SignResponse, WalletError> {
        self.counter = self.counter.wrapping_add(1);
        let mut signature = [0u8; SIG_LEN];
        for (i, b) in signature.iter_mut().enumerate() {
            *b = req.digest[i % DIGEST_LEN] ^ self.counter;
        }
        Ok(SignResponse {
            account_id: req.account_id,
            nonce: req.nonce,
            signature,
        })
    }
}

fn noop_waker() -> Waker {
    unsafe fn clone(_: *const ()) -> RawWaker {
        RawWaker::new(core::ptr::null(), &VTABLE)
    }
    unsafe fn wake(_: *const ()) {}
    unsafe fn wake_by_ref(_: *const ()) {}
    unsafe fn drop(_: *const ()) {}

    static VTABLE: RawWakerVTable = RawWakerVTable::new(clone, wake, wake_by_ref, drop);
    // SAFETY: No-op waker is valid for synchronous single-task polling on the host.
    unsafe { Waker::from_raw(RawWaker::new(core::ptr::null(), &VTABLE)) }
}

pub fn block_on<F: Future>(fut: F) -> F::Output {
    let mut pinned = Box::pin(fut);
    let waker = noop_waker();
    let mut cx = Context::from_waker(&waker);
    loop {
        match Pin::as_mut(&mut pinned).poll(&mut cx) {
            Poll::Ready(val) => return val,
            Poll::Pending => std::thread::yield_now(),
        }
    }
}

pub async fn run_agent_session<T: AsyncWalletTransport>(
    transport: &mut T,
    requests: Vec<SignRequest>,
) -> Result<usize, AgentError> {
    let mut queue = VecDeque::from(requests);
    let mut completed = 0usize;
    while let Some(req) = queue.pop_front() {
        let resp = transport.send_request(&req).await?;
        assert_eq!(resp.account_id, req.account_id);
        assert_eq!(resp.nonce, req.nonce);
        assert_eq!(resp.signature.len(), SIG_LEN);
        completed += 1;
    }
    Ok(completed)
}

fn main() {
    let mut transport = CoreChannelTransport::new(0, StubDeviceSigner { counter: 0 });
    let requests = vec![
        SignRequest {
            account_id: 42,
            nonce: 0,
            digest: [0xAB; DIGEST_LEN],
        },
        SignRequest {
            account_id: 42,
            nonce: 1,
            digest: [0xCD; DIGEST_LEN],
        },
    ];
    let count = block_on(run_agent_session(&mut transport, requests))
        .expect("host wallet agent session should succeed");
    println!("hello_wallet_agent completed {} signed requests", count);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_roundtrip_preserves_fields() {
        let req = SignRequest {
            account_id: 99,
            nonce: 7,
            digest: [0x3C; DIGEST_LEN],
        };
        let encoded = encode_request_frame(&req);
        let decoded = decode_request_frame(&encoded).expect("decode request");
        assert_eq!(decoded.account_id, 99);
        assert_eq!(decoded.nonce, 7);
        assert_eq!(decoded.digest, [0x3C; DIGEST_LEN]);

        let resp = SignResponse {
            account_id: 99,
            nonce: 7,
            signature: [0x7E; SIG_LEN],
        };
        let r_enc = encode_response_frame(&resp);
        let r_dec = decode_response_frame(&r_enc).expect("decode response");
        assert_eq!(r_dec.account_id, 99);
        assert_eq!(r_dec.nonce, 7);
        assert_eq!(r_dec.signature, [0x7E; SIG_LEN]);
    }

    #[test]
    fn session_rejects_replayed_nonce() {
        let mut transport = CoreChannelTransport::new(0, StubDeviceSigner { counter: 0 });
        let requests = vec![
            SignRequest {
                account_id: 42,
                nonce: 0,
                digest: [0x01; DIGEST_LEN],
            },
            SignRequest {
                account_id: 42,
                nonce: 0,
                digest: [0x02; DIGEST_LEN],
            },
        ];
        let err = block_on(run_agent_session(&mut transport, requests))
            .expect_err("replayed nonce should fail");
        assert!(matches!(err, AgentError::Wallet(_)));
    }

    #[test]
    fn decode_rejects_truncated_frame() {
        let err = decode_request_frame(&[0u8; 4]).expect_err("short buffer should fail");
        assert_eq!(err, AgentError::InvalidFrame);
    }
}
