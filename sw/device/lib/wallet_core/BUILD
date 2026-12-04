# Copyright lowRISC contributors (OpenTitan project).
# Licensed under the Apache License, Version 2.0, see LICENSE for details.
# SPDX-License-Identifier: Apache-2.0

load("@rules_rust//rust:defs.bzl", "rust_library", "rust_test")

package(default_visibility = ["//visibility:public"])

rust_library(
    name = "wallet_core",
    srcs = [
        "src/lib.rs",
    ],
)

rust_test(
    name = "wallet_core_test",
    crate = ":wallet_core",
)
