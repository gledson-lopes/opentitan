# Copyright lowRISC contributors (OpenTitan project).
# Licensed under the Apache License, Version 2.0, see LICENSE for details.
# SPDX-License-Identifier: Apache-2.0

load("@rules_rust//rust:defs.bzl", "rust_binary", "rust_test")

package(default_visibility = ["//visibility:public"])

rust_binary(
    name = "hello_wallet_agent",
    srcs = ["src/main.rs"],
    deps = [
        "//sw/device/lib/wallet_core",
    ],
)

rust_test(
    name = "hello_wallet_agent_test",
    srcs = ["src/main.rs"],
    deps = [
        "//sw/device/lib/wallet_core",
    ],
)
