//! Enough CBOR to read one WebAuthn attestation object and one COSE key.
//! Indefinite lengths and tags are rejected.

#[derive(Clone, Debug)]
#[allow(dead_code)]
pub enum Value<'a> {
    Int(i64),
    Bytes(&'a [u8]),
    Text(&'a str),
    Array(alloc::vec::Vec<Value<'a>>),
    Map(alloc::vec::Vec<(Value<'a>, Value<'a>)>),
    Bool(bool),
    Null,
}

pub fn decode(input: &[u8]) -> Result<Value<'_>, ()> {
    let mut p = Parser { input, i: 0, depth: 0 };
    let value = p.value()?;
    if p.i != input.len() {
        return Err(());
    }
    Ok(value)
}

/// Decode one value and return how many bytes it occupied.
pub fn decode_one(input: &[u8]) -> Result<(Value<'_>, usize), ()> {
    let mut p = Parser { input, i: 0, depth: 0 };
    let value = p.value()?;
    Ok((value, p.i))
}

struct Parser<'a> {
    input: &'a [u8],
    i: usize,
    depth: u8,
}

impl<'a> Parser<'a> {
    fn value(&mut self) -> Result<Value<'a>, ()> {
        if self.depth > 8 {
            return Err(());
        }
        let byte = self.u8()?;
        let major = byte >> 5;
        let info = byte & 0x1f;
        let len = self.argument(info)?;
        match major {
            0 => Ok(Value::Int(i64::try_from(len).map_err(|_| ())?)),
            1 => Ok(Value::Int(-1 - i64::try_from(len).map_err(|_| ())?)),
            2 => Ok(Value::Bytes(self.take(len)?)),
            3 => {
                let bytes = self.take(len)?;
                Ok(Value::Text(core::str::from_utf8(bytes).map_err(|_| ())?))
            }
            4 => {
                self.depth += 1;
                let mut items = alloc::vec::Vec::new();
                let mut n = 0;
                while n < len {
                    items.push(self.value()?);
                    n += 1;
                }
                self.depth -= 1;
                Ok(Value::Array(items))
            }
            5 => {
                self.depth += 1;
                let mut items = alloc::vec::Vec::new();
                let mut n = 0;
                while n < len {
                    let key = self.value()?;
                    let val = self.value()?;
                    items.push((key, val));
                    n += 1;
                }
                self.depth -= 1;
                Ok(Value::Map(items))
            }
            7 => match info {
                20 => Ok(Value::Bool(false)),
                21 => Ok(Value::Bool(true)),
                22 => Ok(Value::Null),
                _ => Err(()),
            },
            _ => Err(()),
        }
    }

    fn argument(&mut self, info: u8) -> Result<usize, ()> {
        match info {
            0..=23 => Ok(info as usize),
            24 => Ok(self.u8()? as usize),
            25 => {
                let b = self.take(2)?;
                Ok(u16::from_be_bytes([b[0], b[1]]) as usize)
            }
            26 => {
                let b = self.take(4)?;
                Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize)
            }
            _ => Err(()),
        }
    }

    fn u8(&mut self) -> Result<u8, ()> {
        Ok(self.take(1)?[0])
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], ()> {
        let end = self.i.checked_add(n).ok_or(())?;
        if end > self.input.len() {
            return Err(());
        }
        let out = &self.input[self.i..end];
        self.i = end;
        Ok(out)
    }
}

impl<'a> Value<'a> {
    pub fn map_get(&self, key: &Value<'a>) -> Option<&Value<'a>> {
        let Value::Map(items) = self else {
            return None;
        };
        for (k, v) in items {
            if cbor_eq(k, key) {
                return Some(v);
            }
        }
        None
    }
}

fn cbor_eq(a: &Value<'_>, b: &Value<'_>) -> bool {
    match (a, b) {
        (Value::Int(x), Value::Int(y)) => x == y,
        (Value::Text(x), Value::Text(y)) => x == y,
        (Value::Bytes(x), Value::Bytes(y)) => x == y,
        _ => false,
    }
}
