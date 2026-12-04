# Copyright lowRISC contributors (OpenTitan project).
# Licensed under the Apache License, Version 2.0, see LICENSE for details.
# SPDX-License-Identifier: Apache-2.0

load("@rules_rust//rust:defs.bzl", "rust_library", "rust_test")

package(default_visibility = ["//visibility:public"])

genrule(
    name = "stage_otbn_tock_regs",
    srcs = ["//hw/top/tock:otbn_regs"],
    outs = ["src/otbn_regs_gen.rs"],
    cmd = "cp $(location //hw/top/tock:otbn_regs) $@",
)

rust_library(
    name = "wallet_otbn_capsule",
    srcs = [
        "src/lib.rs",
        ":stage_otbn_tock_regs",
    ],
    deps = [
        "//sw/device/lib/wallet_core",
    ],
)

rust_test(
    name = "wallet_otbn_capsule_test",
    srcs = [
        "src/lib.rs",
        ":stage_otbn_tock_regs",
    ],
    deps = [
        "//sw/device/lib/wallet_core",
    ],
)
