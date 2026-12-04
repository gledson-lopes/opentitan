/* Copyright lowRISC contributors (OpenTitan project). */
/* Licensed under the Apache License, Version 2.0, see LICENSE for details. */
/* SPDX-License-Identifier: Apache-2.0 */

.section .text.start
.globl _start
_start:
  /* Load 256-bit input digest/message into w0 */
  la    x2, msg_in
  bn.lid x0, 0(x2)

  /* Load 256-bit stub tag/key material into w1 */
  la    x3, key_tag_in
  bn.lid x1, 0(x3)

  /* Stub "hello wallet" transform: w2 = w0 ^ w1 */
  bn.xor w2, w0, w1

  /* Store 256-bit output into sig_out */
  la    x4, sig_out
  bn.sid x2, 0(x4)

  /* Halt OTBN execution */
  ecall

.section .data
.balign 32
.globl msg_in
msg_in:
  .zero 32

.balign 32
.globl key_tag_in
key_tag_in:
  .word 0x48454c4c
  .word 0x4f57414c
  .word 0x4c455431
  .word 0x32333435
  .word 0x61626364
  .word 0x65666768
  .word 0x696a6b6c
  .word 0x6d6e6f70

.balign 32
.globl sig_out
sig_out:
  .zero 32
