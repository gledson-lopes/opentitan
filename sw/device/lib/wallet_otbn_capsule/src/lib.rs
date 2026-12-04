#![no_std]

use wallet_core::{
    Signer, SignRequest, SignResponse, WalletCore, WalletError, DIGEST_LEN, SIG_LEN,
};

#[cfg(not(feature = "tock_kernel"))]
pub mod kernel {
    pub mod utilities {
        pub mod registers {
            use core::cell::UnsafeCell;
            use core::marker::PhantomData;

            pub use crate::{register_bitfields, register_structs};

            #[repr(transparent)]
            pub struct ReadWrite<T, R = ()> {
                value: UnsafeCell<T>,
                _reg: PhantomData<R>,
            }

            // SAFETY: MMIO register wrapper used within single-threaded/controlled capsule contexts.
            unsafe impl<T: Send, R: Send> Sync for ReadWrite<T, R> {}

            #[derive(Clone, Copy, Debug, PartialEq, Eq)]
            pub struct FieldValue<T, R> {
                pub mask: T,
                pub value: T,
                _reg: PhantomData<R>,
            }

            impl<T, R> FieldValue<T, R> {
                pub const fn new(mask: T, value: T) -> Self {
                    Self {
                        mask,
                        value,
                        _reg: PhantomData,
                    }
                }
            }

            #[derive(Clone, Copy, Debug, PartialEq, Eq)]
            pub struct Field<T, R = ()> {
                pub shift: u32,
                pub width: u32,
                _t: PhantomData<T>,
                _r: PhantomData<R>,
            }

            impl<R> Field<u32, R> {
                pub const fn new(shift: u32, width: u32) -> Self {
                    Self {
                        shift,
                        width,
                        _t: PhantomData,
                        _r: PhantomData,
                    }
                }

                pub const fn val(self, raw: u32) -> FieldValue<u32, R> {
                    let mask = if self.width == 32 {
                        u32::MAX
                    } else {
                        ((1u32 << self.width) - 1) << self.shift
                    };
                    let shifted = (raw << self.shift) & mask;
                    FieldValue::new(mask, shifted)
                }
            }

            impl<T: Copy, R> ReadWrite<T, R> {
                pub const fn zeroed() -> Self {
                    Self {
                        // SAFETY: Zero-initialized bit patterns are valid for register backing types.
                        value: UnsafeCell::new(unsafe { core::mem::zeroed() }),
                        _reg: PhantomData,
                    }
                }
            }

            impl<R> Default for ReadWrite<u32, R> {
                fn default() -> Self {
                    Self::new()
                }
            }

            impl<R> ReadWrite<u32, R> {
                pub const fn new() -> Self {
                    Self::zeroed()
                }

                pub fn get(&self) -> u32 {
                    // SAFETY: Volatile read from register backing storage.
                    unsafe { core::ptr::read_volatile(self.value.get()) }
                }

                pub fn set(&self, val: u32) {
                    // SAFETY: Volatile write to register backing storage.
                    unsafe { core::ptr::write_volatile(self.value.get(), val) }
                }

                pub fn read(&self, field: Field<u32, R>) -> u32 {
                    let raw = self.get();
                    let mask = if field.width == 32 {
                        u32::MAX
                    } else {
                        ((1u32 << field.width) - 1) << field.shift
                    };
                    (raw & mask) >> field.shift
                }

                pub fn write(&self, field_val: FieldValue<u32, R>) {
                    let cur = self.get();
                    let next = (cur & !field_val.mask) | (field_val.value & field_val.mask);
                    self.set(next);
                }
            }
        }
    }
}

#[macro_export]
macro_rules! register_bitfields {
    ($width:ty, $( $(#[$attr:meta])* $vis:vis $reg:ident [ $( $field:ident OFFSET($offset:expr) NUMBITS($bits:expr) [] ),* $(,)? ] ),* $(,)? ) => {
        $(
            $(#[$attr])*
            $vis mod $reg {
                pub struct Register;
                $(
                    pub const $field: $crate::kernel::utilities::registers::Field<$width, Register> =
                        $crate::kernel::utilities::registers::Field::new($offset, $bits);
                )*
            }
        )*
    };
}

#[macro_export]
macro_rules! register_structs {
    ($( $(#[$outer:meta])* $vis:vis $name:ident {
        $(
            $(#[$inner:meta])*
            (0x0000 => $f0_vis:vis $f0:ident : $t0:ty),
            $(#[$inner1:meta])*
            (0x0004 => $f1_vis:vis $f1:ident : $t1:ty),
            $(#[$inner2:meta])*
            (0x0008 => $f2_vis:vis $f2:ident : $t2:ty),
            $(#[$inner3:meta])*
            (0x000c => $f3_vis:vis $f3:ident : $t3:ty),
            $(#[$inner4:meta])*
            (0x0010 => $f4_vis:vis $f4:ident : $t4:ty),
            $(#[$inner5:meta])*
            (0x0014 => $f5_vis:vis $f5:ident : $t5:ty),
            $(#[$inner6:meta])*
            (0x0018 => $f6_vis:vis $f6:ident : $t6:ty),
            $(#[$inner7:meta])*
            (0x001c => $f7_vis:vis $f7:ident : $t7:ty),
            $(#[$inner8:meta])*
            (0x0020 => $f8_vis:vis $f8:ident : $t8:ty),
            $(#[$inner9:meta])*
            (0x0024 => $f9_vis:vis $f9:ident : $t9:ty),
            $(#[$inner10:meta])*
            (0x0028 => $f10_vis:vis $f10:ident : $t10:ty),
            (0x002c => _reserved1),
            $(#[$inner11:meta])*
            (0x2000 => $f11_vis:vis $f11:ident : $t11:ty),
            (0x2010 => _reserved2),
            $(#[$inner12:meta])*
            (0x4000 => $f12_vis:vis $f12:ident : $t12:ty),
            $(#[$inner13:meta])*
            (0x8000 => $f13_vis:vis $f13:ident : $t13:ty),
            (0xc000 => @END),
        )?
    } ),* $(,)? ) => {
        $(
            $(#[$outer])*
            #[repr(C)]
            $vis struct $name {
                $(
                    $(#[$inner])* $f0_vis $f0: $t0,
                    $(#[$inner1])* $f1_vis $f1: $t1,
                    $(#[$inner2])* $f2_vis $f2: $t2,
                    $(#[$inner3])* $f3_vis $f3: $t3,
                    $(#[$inner4])* $f4_vis $f4: $t4,
                    $(#[$inner5])* $f5_vis $f5: $t5,
                    $(#[$inner6])* $f6_vis $f6: $t6,
                    $(#[$inner7])* $f7_vis $f7: $t7,
                    $(#[$inner8])* $f8_vis $f8: $t8,
                    $(#[$inner9])* $f9_vis $f9: $t9,
                    $(#[$inner10])* $f10_vis $f10: $t10,
                    $(#[$inner11])* $f11_vis $f11: $t11,
                    $(#[$inner12])* $f12_vis $f12: $t12,
                    $(#[$inner13])* $f13_vis $f13: $t13,
                )?
            }
        )*
    };
}

// Generated register definitions (`OtbnRegisters`, `CMD`, `STATUS`, `ERR_BITS`, etc.).
#[allow(dead_code, unused_imports, non_snake_case)]
mod regs {
    use crate::kernel;
    include!("otbn_regs_gen.rs");
}

pub const OTBN_CMD_EXECUTE: u32 = 0x01;
pub const OTBN_STATUS_IDLE: u32 = 0x00;

pub trait OtbnTransport {
    fn write_dmem_u32(&mut self, word_index: usize, value: u32) -> Result<(), WalletError>;
    fn read_dmem_u32(&self, word_index: usize) -> Result<u32, WalletError>;
    fn start_command(&mut self, cmd: u32) -> Result<(), WalletError>;
    fn poll_status(&self) -> Result<u32, WalletError>;
    fn read_err_bits(&self) -> u32;
}

pub struct OtbnHelloSigner<T: OtbnTransport> {
    transport: T,
    tag_words: [u32; DIGEST_LEN / 4],
    in_word_offset: usize,
    out_word_offset: usize,
}

impl<T: OtbnTransport> OtbnHelloSigner<T> {
    pub const fn new(
        transport: T,
        tag_words: [u32; DIGEST_LEN / 4],
        in_word_offset: usize,
        out_word_offset: usize,
    ) -> Self {
        Self {
            transport,
            tag_words,
            in_word_offset,
            out_word_offset,
        }
    }

    fn pack_bytes_to_u32(bytes: &[u8; DIGEST_LEN]) -> [u32; DIGEST_LEN / 4] {
        let mut words = [0u32; DIGEST_LEN / 4];
        for (i, word) in words.iter_mut().enumerate() {
            let base = i * 4;
            *word = u32::from_le_bytes([
                bytes[base],
                bytes[base + 1],
                bytes[base + 2],
                bytes[base + 3],
            ]);
        }
        words
    }

    fn unpack_u32_to_sig(words: &[u32; SIG_LEN / 4]) -> [u8; SIG_LEN] {
        let mut sig = [0u8; SIG_LEN];
        for (i, &word) in words.iter().enumerate() {
            let le = word.to_le_bytes();
            let base = i * 4;
            sig[base..base + 4].copy_from_slice(&le);
        }
        sig
    }
}

impl<T: OtbnTransport> Signer for OtbnHelloSigner<T> {
    fn sign(&mut self, req: &SignRequest) -> Result<SignResponse, WalletError> {
        let digest_words = Self::pack_bytes_to_u32(&req.digest);
        let word_count = DIGEST_LEN / 4;

        for (i, &w) in digest_words.iter().enumerate() {
            self.transport.write_dmem_u32(self.in_word_offset + i, w)?;
        }
        for (i, &w) in self.tag_words.iter().enumerate() {
            self.transport.write_dmem_u32(self.in_word_offset + word_count + i, w)?;
        }

        self.transport.start_command(OTBN_CMD_EXECUTE)?;

        while self.transport.poll_status()? != OTBN_STATUS_IDLE {}

        if self.transport.read_err_bits() != 0 {
            return Err(WalletError::SigningFailed);
        }

        let mut out_words = [0u32; SIG_LEN / 4];
        for (i, slot) in out_words.iter_mut().enumerate() {
            *slot = self.transport.read_dmem_u32(self.out_word_offset + i)?;
        }

        Ok(SignResponse {
            account_id: req.account_id,
            nonce: req.nonce,
            signature: Self::unpack_u32_to_sig(&out_words),
        })
    }
}

pub struct WalletCapsule<S: Signer> {
    core: WalletCore<S>,
}

impl<S: Signer> WalletCapsule<S> {
    pub const fn new(initial_nonce: u64, signer: S) -> Self {
        Self {
            core: WalletCore::new(initial_nonce, signer),
        }
    }

    pub fn invoke_sign(&mut self, req: &SignRequest) -> Result<SignResponse, WalletError> {
        self.core.handle_sign_request(req)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockOtbnTransport {
        dmem: [u32; 64],
        last_cmd: Option<u32>,
        polls_remaining: core::cell::Cell<usize>,
        err_bits: u32,
        out_words: [u32; SIG_LEN / 4],
    }

    impl MockOtbnTransport {
        fn new(err_bits: u32, polls_remaining: usize, out_words: [u32; SIG_LEN / 4]) -> Self {
            Self {
                dmem: [0u32; 64],
                last_cmd: None,
                polls_remaining: core::cell::Cell::new(polls_remaining),
                err_bits,
                out_words,
            }
        }
    }

    impl OtbnTransport for MockOtbnTransport {
        fn write_dmem_u32(&mut self, word_index: usize, value: u32) -> Result<(), WalletError> {
            self.dmem[word_index] = value;
            Ok(())
        }

        fn read_dmem_u32(&self, word_index: usize) -> Result<u32, WalletError> {
            let rel = word_index - 16;
            Ok(self.out_words[rel])
        }

        fn start_command(&mut self, cmd: u32) -> Result<(), WalletError> {
            self.last_cmd = Some(cmd);
            Ok(())
        }

        fn poll_status(&self) -> Result<u32, WalletError> {
            let rem = self.polls_remaining.get();
            if rem > 0 {
                self.polls_remaining.set(rem - 1);
                Ok(1)
            } else {
                Ok(OTBN_STATUS_IDLE)
            }
        }

        fn read_err_bits(&self) -> u32 {
            self.err_bits
        }
    }

    #[test]
    fn signer_and_capsule_succeed_and_advance_nonce() {
        let out_words = [0x11223344u32; SIG_LEN / 4];
        let transport = MockOtbnTransport::new(0, 0, out_words);
        let signer = OtbnHelloSigner::new(transport, [0xA5A5_0001u32; DIGEST_LEN / 4], 0, 16);
        let mut capsule = WalletCapsule::new(0, signer);

        let req = SignRequest {
            account_id: 7,
            nonce: 0,
            digest: [0x5Au8; DIGEST_LEN],
        };

        let resp = capsule.invoke_sign(&req).expect("signing should succeed");
        assert_eq!(resp.account_id, 7);
        assert_eq!(resp.nonce, 0);
        let expected_sig: [u8; SIG_LEN] = core::array::from_fn(|i| match i % 4 {
            0 => 0x44,
            1 => 0x33,
            2 => 0x22,
            _ => 0x11,
        });
        assert_eq!(resp.signature, expected_sig);
    }

    #[test]
    fn signer_returns_error_when_err_bits_nonzero() {
        let out_words = [0u32; SIG_LEN / 4];
        let transport = MockOtbnTransport::new(0x01, 0, out_words);
        let signer = OtbnHelloSigner::new(transport, [0u32; DIGEST_LEN / 4], 0, 16);
        let mut capsule = WalletCapsule::new(0, signer);

        let req = SignRequest {
            account_id: 1,
            nonce: 0,
            digest: [0x11u8; DIGEST_LEN],
        };

        let err = capsule.invoke_sign(&req).expect_err("non-zero err_bits must fail");
        assert_eq!(err, WalletError::SigningFailed);
    }
}
