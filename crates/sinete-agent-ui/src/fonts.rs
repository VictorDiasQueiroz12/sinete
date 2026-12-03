//! Embedded Geist fonts (SIL OFL 1.1, see `fonts/OFL.txt`).
//!
//! The files come from the Geist v1.9.2 release
//! (`geist-font-v1.9.2.zip`, SHA-256
//! `15f066d58dcb99fb10014a49913009fdaf41e464cfb8851a44b44e593c95d3d8`, as
//! published by GitHub for <https://github.com/vercel/geist-font>). Each
//! file's own SHA-256 is pinned below and checked by a unit test, so a
//! swapped font fails CI. Only the weights the screens use are embedded
//! (about 530 KiB).

use iced::Font;
use iced::font::{Family, Weight};

/// Geist Regular, Semibold and Bold, and Geist Mono Medium, as
/// `(file name, bytes, SHA-256)`.
pub(crate) const FILES: [(&str, &[u8], &str); 4] = [
    (
        "Geist-Regular.ttf",
        include_bytes!("../fonts/Geist-Regular.ttf"),
        "2c460a7a71063e53491f343d44b382267bc0cf496e31db64865f962af3152e68",
    ),
    (
        "Geist-SemiBold.ttf",
        include_bytes!("../fonts/Geist-SemiBold.ttf"),
        "01923aa148e5202ae70a2e11b2ab4dc41b80bcc374aedccc913d47bb2f591c06",
    ),
    (
        "Geist-Bold.ttf",
        include_bytes!("../fonts/Geist-Bold.ttf"),
        "1c24df313b8ddc9550e060cfe5321c6374997f2892880af303b5ded45fed2582",
    ),
    (
        "GeistMono-Medium.ttf",
        include_bytes!("../fonts/GeistMono-Medium.ttf"),
        "34c0828460d47e697655bc9d730027a4b8baf6e6c9aa46f5f32b653b4797cf36",
    ),
];

/// Body text.
pub(crate) const REGULAR: Font = Font::with_name("Geist");

/// Labels, buttons, tabs.
pub(crate) const SEMIBOLD: Font = Font {
    weight: Weight::Semibold,
    ..REGULAR
};

/// Titles and names.
pub(crate) const BOLD: Font = Font {
    weight: Weight::Bold,
    ..REGULAR
};

/// Codes, paths, times.
pub(crate) const MONO: Font = Font {
    family: Family::Name("Geist Mono"),
    weight: Weight::Medium,
    ..Font::DEFAULT
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::fmt::Write as _;

    /// Plain SHA-256 (FIPS 180-4), test-only, so the pin needs no crate.
    /// Variable names follow the standard.
    #[allow(clippy::many_single_char_names, clippy::too_many_lines)]
    fn sha256(data: &[u8]) -> String {
        const K: [u32; 64] = [
            0x428a_2f98,
            0x7137_4491,
            0xb5c0_fbcf,
            0xe9b5_dba5,
            0x3956_c25b,
            0x59f1_11f1,
            0x923f_82a4,
            0xab1c_5ed5,
            0xd807_aa98,
            0x1283_5b01,
            0x2431_85be,
            0x550c_7dc3,
            0x72be_5d74,
            0x80de_b1fe,
            0x9bdc_06a7,
            0xc19b_f174,
            0xe49b_69c1,
            0xefbe_4786,
            0x0fc1_9dc6,
            0x240c_a1cc,
            0x2de9_2c6f,
            0x4a74_84aa,
            0x5cb0_a9dc,
            0x76f9_88da,
            0x983e_5152,
            0xa831_c66d,
            0xb003_27c8,
            0xbf59_7fc7,
            0xc6e0_0bf3,
            0xd5a7_9147,
            0x06ca_6351,
            0x1429_2967,
            0x27b7_0a85,
            0x2e1b_2138,
            0x4d2c_6dfc,
            0x5338_0d13,
            0x650a_7354,
            0x766a_0abb,
            0x81c2_c92e,
            0x9272_2c85,
            0xa2bf_e8a1,
            0xa81a_664b,
            0xc24b_8b70,
            0xc76c_51a3,
            0xd192_e819,
            0xd699_0624,
            0xf40e_3585,
            0x106a_a070,
            0x19a4_c116,
            0x1e37_6c08,
            0x2748_774c,
            0x34b0_bcb5,
            0x391c_0cb3,
            0x4ed8_aa4a,
            0x5b9c_ca4f,
            0x682e_6ff3,
            0x748f_82ee,
            0x78a5_636f,
            0x84c8_7814,
            0x8cc7_0208,
            0x90be_fffa,
            0xa450_6ceb,
            0xbef9_a3f7,
            0xc671_78f2,
        ];
        let mut h: [u32; 8] = [
            0x6a09_e667,
            0xbb67_ae85,
            0x3c6e_f372,
            0xa54f_f53a,
            0x510e_527f,
            0x9b05_688c,
            0x1f83_d9ab,
            0x5be0_cd19,
        ];
        let mut msg = data.to_vec();
        let bits = (data.len() as u64) * 8;
        msg.push(0x80);
        while msg.len() % 64 != 56 {
            msg.push(0);
        }
        msg.extend_from_slice(&bits.to_be_bytes());
        for block in msg.chunks(64) {
            let mut w = [0u32; 64];
            for (i, word) in block.chunks(4).enumerate() {
                w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
            }
            for i in 16..64 {
                let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
                let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
                w[i] = w[i - 16]
                    .wrapping_add(s0)
                    .wrapping_add(w[i - 7])
                    .wrapping_add(s1);
            }
            let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
            for i in 0..64 {
                let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
                let ch = (e & f) ^ (!e & g);
                let t1 = hh
                    .wrapping_add(s1)
                    .wrapping_add(ch)
                    .wrapping_add(K[i])
                    .wrapping_add(w[i]);
                let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
                let maj = (a & b) ^ (a & c) ^ (b & c);
                let t2 = s0.wrapping_add(maj);
                hh = g;
                g = f;
                f = e;
                e = d.wrapping_add(t1);
                d = c;
                c = b;
                b = a;
                a = t1.wrapping_add(t2);
            }
            for (x, y) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
                *x = x.wrapping_add(y);
            }
        }
        h.iter().fold(String::new(), |mut out, x| {
            let _ = write!(out, "{x:08x}");
            out
        })
    }

    #[test]
    fn sha256_known_answers() {
        assert_eq!(
            sha256(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn embedded_fonts_match_their_pinned_hashes() {
        for (name, bytes, pinned) in FILES {
            assert_eq!(sha256(bytes), pinned, "{name}");
        }
    }
}
