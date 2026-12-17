//! Flat WebAuthn clientDataJSON. Nested values are skipped, not interpreted.

pub struct ClientData {
    pub ty: alloc::vec::Vec<u8>,
    pub challenge: alloc::vec::Vec<u8>,
    pub origin: alloc::vec::Vec<u8>,
}

pub fn parse(input: &[u8]) -> Result<ClientData, ()> {
    let mut p = P { s: input, i: 0 };
    p.ws();
    p.byte(b'{')?;
    let mut ty = None;
    let mut challenge = None;
    let mut origin = None;
    let mut cross_origin = None;
    loop {
        p.ws();
        if p.eat(b'}') {
            break;
        }
        let key = p.string()?;
        p.ws();
        p.byte(b':')?;
        p.ws();
        match key.as_slice() {
            b"type" => assign(&mut ty, p.string()?)?,
            b"challenge" => assign(&mut challenge, p.string()?)?,
            b"origin" => assign(&mut origin, p.string()?)?,
            b"crossOrigin" => assign_bool(&mut cross_origin, p.boolean()?)?,
            _ => p.skip()?,
        }
        p.ws();
        if p.eat(b',') {
            continue;
        }
        if p.eat(b'}') {
            break;
        }
        return Err(());
    }
    p.ws();
    if p.i != p.s.len() {
        return Err(());
    }
    if cross_origin == Some(true) {
        return Err(());
    }
    Ok(ClientData {
        ty: ty.ok_or(())?,
        challenge: challenge.ok_or(())?,
        origin: origin.ok_or(())?,
    })
}

fn assign(slot: &mut Option<alloc::vec::Vec<u8>>, value: alloc::vec::Vec<u8>) -> Result<(), ()> {
    if slot.is_some() {
        return Err(());
    }
    *slot = Some(value);
    Ok(())
}

fn assign_bool(slot: &mut Option<bool>, value: bool) -> Result<(), ()> {
    if slot.is_some() {
        return Err(());
    }
    *slot = Some(value);
    Ok(())
}

struct P<'a> {
    s: &'a [u8],
    i: usize,
}

impl<'a> P<'a> {
    fn ws(&mut self) {
        while matches!(self.s.get(self.i), Some(b' ' | b'\n' | b'\r' | b'\t')) {
            self.i += 1;
        }
    }

    fn eat(&mut self, b: u8) -> bool {
        if self.s.get(self.i) == Some(&b) {
            self.i += 1;
            true
        } else {
            false
        }
    }

    fn byte(&mut self, b: u8) -> Result<(), ()> {
        if self.eat(b) {
            Ok(())
        } else {
            Err(())
        }
    }

    fn string(&mut self) -> Result<alloc::vec::Vec<u8>, ()> {
        self.byte(b'"')?;
        let mut out = alloc::vec::Vec::new();
        loop {
            let c = *self.s.get(self.i).ok_or(())?;
            self.i += 1;
            match c {
                b'"' => return Ok(out),
                b'\\' => {
                    let e = *self.s.get(self.i).ok_or(())?;
                    self.i += 1;
                    match e {
                        b'"' | b'\\' | b'/' => out.push(e),
                        b'b' => out.push(0x08),
                        b'f' => out.push(0x0c),
                        b'n' => out.push(b'\n'),
                        b'r' => out.push(b'\r'),
                        b't' => out.push(b'\t'),
                        b'u' => {
                            let hex = self.s.get(self.i..self.i + 4).ok_or(())?;
                            self.i += 4;
                            let mut v = 0u16;
                            for h in hex {
                                v = v << 4 | hex_val(*h).ok_or(())?;
                            }
                            if v < 0x80 {
                                out.push(v as u8);
                            } else if v < 0x800 {
                                out.push(0xc0 | (v >> 6) as u8);
                                out.push(0x80 | (v & 0x3f) as u8);
                            } else {
                                out.push(0xe0 | (v >> 12) as u8);
                                out.push(0x80 | ((v >> 6) & 0x3f) as u8);
                                out.push(0x80 | (v & 0x3f) as u8);
                            }
                        }
                        _ => return Err(()),
                    }
                }
                0x20..=0x7e => out.push(c),
                _ => return Err(()),
            }
            if out.len() > 512 {
                return Err(());
            }
        }
    }

    fn boolean(&mut self) -> Result<bool, ()> {
        if self.s.get(self.i..).unwrap_or_default().starts_with(b"true") {
            self.i += 4;
            Ok(true)
        } else if self.s.get(self.i..).unwrap_or_default().starts_with(b"false") {
            self.i += 5;
            Ok(false)
        } else {
            Err(())
        }
    }

    fn skip(&mut self) -> Result<(), ()> {
        self.ws();
        match *self.s.get(self.i).ok_or(())? {
            b'"' => {
                self.string()?;
            }
            b'{' => {
                self.i += 1;
                loop {
                    self.ws();
                    if self.eat(b'}') {
                        break;
                    }
                    self.string()?;
                    self.ws();
                    self.byte(b':')?;
                    self.skip()?;
                    self.ws();
                    if self.eat(b',') {
                        continue;
                    }
                    self.byte(b'}')?;
                    break;
                }
            }
            b'[' => {
                self.i += 1;
                loop {
                    self.ws();
                    if self.eat(b']') {
                        break;
                    }
                    self.skip()?;
                    self.ws();
                    if self.eat(b',') {
                        continue;
                    }
                    self.byte(b']')?;
                    break;
                }
            }
            b't' => {
                self.boolean()?;
            }
            b'f' => {
                self.boolean()?;
            }
            b'n' => {
                if self.s.get(self.i..).unwrap_or_default().starts_with(b"null") {
                    self.i += 4;
                } else {
                    return Err(());
                }
            }
            b'-' | b'0'..=b'9' => {
                if self.eat(b'-') {}
                if !matches!(self.s.get(self.i), Some(b'0'..=b'9')) {
                    return Err(());
                }
                while matches!(self.s.get(self.i), Some(b'0'..=b'9')) {
                    self.i += 1;
                }
                if self.eat(b'.') {
                    if !matches!(self.s.get(self.i), Some(b'0'..=b'9')) {
                        return Err(());
                    }
                    while matches!(self.s.get(self.i), Some(b'0'..=b'9')) {
                        self.i += 1;
                    }
                }
            }
            _ => return Err(()),
        }
        Ok(())
    }
}

fn hex_val(c: u8) -> Option<u16> {
    match c {
        b'0'..=b'9' => Some((c - b'0') as u16),
        b'a'..=b'f' => Some((c - b'a' + 10) as u16),
        b'A'..=b'F' => Some((c - b'A' + 10) as u16),
        _ => None,
    }
}
