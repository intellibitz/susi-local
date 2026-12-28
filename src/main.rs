// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]

fn main() {
    let code = susi_local::cli::run(std::env::args().skip(1));
    std::process::exit(code);
}
