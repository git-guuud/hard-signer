#[allow(dead_code)]
const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

#[allow(dead_code)]
pub fn encode(input: &[u8]) -> alloc::vec::Vec<u8> {
    let mut out = alloc::vec::Vec::with_capacity(input.len().div_ceil(3) * 4);
    let mut i = 0;
    while i + 3 <= input.len() {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8) | (input[i + 2] as u32);
        out.push(ALPHABET[((n >> 18) & 63) as usize]);
        out.push(ALPHABET[((n >> 12) & 63) as usize]);
        out.push(ALPHABET[((n >> 6) & 63) as usize]);
        out.push(ALPHABET[(n & 63) as usize]);
        i += 3;
    }
    let rest = input.len() - i;
    if rest == 1 {
        let n = (input[i] as u32) << 16;
        out.push(ALPHABET[((n >> 18) & 63) as usize]);
        out.push(ALPHABET[((n >> 12) & 63) as usize]);
    } else if rest == 2 {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8);
        out.push(ALPHABET[((n >> 18) & 63) as usize]);
        out.push(ALPHABET[((n >> 12) & 63) as usize]);
        out.push(ALPHABET[((n >> 6) & 63) as usize]);
    }
    out
}

pub fn decode(input: &[u8]) -> Option<alloc::vec::Vec<u8>> {
    if input.len() > 256 {
        return None;
    }
    fn val(c: u8) -> Option<u8> {
        match c {
            b'A'..=b'Z' => Some(c - b'A'),
            b'a'..=b'z' => Some(c - b'a' + 26),
            b'0'..=b'9' => Some(c - b'0' + 52),
            b'-' => Some(62),
            b'_' => Some(63),
            _ => None,
        }
    }
    let mut body = input;
    if body.len() % 4 == 1 {
        return None;
    }
    while body.last() == Some(&b'=') {
        body = &body[..body.len() - 1];
    }
    let mut out = alloc::vec::Vec::with_capacity(body.len() * 3 / 4);
    let mut i = 0;
    while i + 4 <= body.len() {
        let a = val(body[i])? as u32;
        let b = val(body[i + 1])? as u32;
        let c = val(body[i + 2])? as u32;
        let d = val(body[i + 3])? as u32;
        let n = (a << 18) | (b << 12) | (c << 6) | d;
        out.push((n >> 16) as u8);
        out.push((n >> 8) as u8);
        out.push(n as u8);
        i += 4;
    }
    match body.len() - i {
        0 => {}
        2 => {
            let a = val(body[i])? as u32;
            let b = val(body[i + 1])? as u32;
            let n = (a << 18) | (b << 12);
            out.push((n >> 16) as u8);
        }
        3 => {
            let a = val(body[i])? as u32;
            let b = val(body[i + 1])? as u32;
            let c = val(body[i + 2])? as u32;
            let n = (a << 18) | (b << 12) | (c << 6);
            out.push((n >> 16) as u8);
            out.push((n >> 8) as u8);
        }
        _ => return None,
    }
    Some(out)
}
