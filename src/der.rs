//! Strict DER walk for one shape of certificate: SHA-256 with RSA, P-256 subject key.
//! The signed body is returned with its tag and length, which is what the signature covers.

#[derive(Clone, Copy, Debug)]
pub enum DerError {
    Outer,
    Version,
    Serial,
    Algorithm,
    Issuer,
    Validity,
    Subject,
    PublicKey,
    Signature,
    Trailing,
}

pub struct Certificate<'a> {
    pub tbs: &'a [u8],
    pub signature: [u8; 256],
    pub issuer_cn: &'a [u8],
    pub public_key: [u8; 65],
}

pub fn parse_certificate(input: &[u8]) -> Result<Certificate<'_>, DerError> {
    let mut r = Reader { b: input, i: 0 };
    let (tag, len) = r.header().map_err(|_| DerError::Outer)?;
    if tag != 0x30 || r.i + len != input.len() {
        return Err(DerError::Outer);
    }
    let tbs_at = r.i;
    let (tbs_tag, tbs_len) = r.header().map_err(|_| DerError::Outer)?;
    if tbs_tag != 0x30 {
        return Err(DerError::Outer);
    }
    let tbs_end = r.i + tbs_len;
    if tbs_end > input.len() {
        return Err(DerError::Outer);
    }
    let tbs = &input[tbs_at..tbs_end];
    let header_len = tbs.len() - tbs_len;
    let mut tbs_body = Reader {
        b: &tbs[header_len..],
        i: 0,
    };
    let (issuer_cn, public_key) = parse_tbs_body(&mut tbs_body)?;
    r.i = tbs_end;
    parse_sha256_rsa(&mut r).map_err(|_| DerError::Algorithm)?;
    let signature = parse_rsa_signature(&mut r)?;
    if r.i != input.len() {
        return Err(DerError::Trailing);
    }
    Ok(Certificate {
        tbs,
        signature,
        issuer_cn,
        public_key,
    })
}

fn parse_tbs_body<'a>(r: &mut Reader<'a>) -> Result<(&'a [u8], [u8; 65]), DerError> {
    if r.rest().first() == Some(&0xa0) {
        let version = r.tlv(0xa0).map_err(|_| DerError::Version)?;
        let mut v = Reader { b: version, i: 0 };
        let integer = v.tlv(0x02).map_err(|_| DerError::Version)?;
        if integer != [0x02] || v.i != v.b.len() {
            return Err(DerError::Version);
        }
    }
    let serial = r.tlv(0x02).map_err(|_| DerError::Serial)?;
    if serial.is_empty() || serial.len() > 21 || serial[0] & 0x80 != 0 {
        return Err(DerError::Serial);
    }
    parse_sha256_rsa(r).map_err(|_| DerError::Algorithm)?;
    let (issuer_cn, _) = parse_name(r).map_err(|_| DerError::Issuer)?;
    let issuer_cn = issuer_cn.ok_or(DerError::Issuer)?;
    let validity = r.tlv(0x30).map_err(|_| DerError::Validity)?;
    let mut times = Reader { b: validity, i: 0 };
    skip_time(&mut times).map_err(|_| DerError::Validity)?;
    skip_time(&mut times).map_err(|_| DerError::Validity)?;
    if times.i != times.b.len() {
        return Err(DerError::Validity);
    }
    let (_, attestation) = parse_name(r).map_err(|_| DerError::Subject)?;
    if !attestation {
        return Err(DerError::Subject);
    }
    let public_key = parse_p256_spki(r).map_err(|_| DerError::PublicKey)?;
    if r.rest().first() == Some(&0xa3) {
        r.tlv(0xa3).map_err(|_| DerError::Trailing)?;
    }
    if r.i != r.b.len() {
        return Err(DerError::Trailing);
    }
    Ok((issuer_cn, public_key))
}

fn parse_sha256_rsa(r: &mut Reader<'_>) -> Result<(), ()> {
    let body = r.tlv(0x30)?;
    let mut a = Reader { b: body, i: 0 };
    let oid = a.tlv(0x06)?;
    if oid != [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b] {
        return Err(());
    }
    if a.i != a.b.len() {
        let null_value = a.tlv(0x05)?;
        if !null_value.is_empty() || a.i != a.b.len() {
            return Err(());
        }
    }
    Ok(())
}

fn parse_name<'a>(r: &mut Reader<'a>) -> Result<(Option<&'a [u8]>, bool), ()> {
    let body = r.tlv(0x30)?;
    let mut rdns = Reader { b: body, i: 0 };
    let mut cn = None;
    let mut attestation = false;
    while rdns.i < rdns.b.len() {
        let set = rdns.tlv(0x31)?;
        let mut attrs = Reader { b: set, i: 0 };
        while attrs.i < attrs.b.len() {
            let attr = attrs.tlv(0x30)?;
            let mut one = Reader { b: attr, i: 0 };
            let oid = one.tlv(0x06)?;
            let (tag, len) = one.header()?;
            let value = one.take(len)?;
            if one.i != one.b.len() {
                return Err(());
            }
            if !matches!(tag, 0x0c | 0x13 | 0x14 | 0x16) {
                return Err(());
            }
            if oid == [0x55, 0x04, 0x03] {
                if cn.is_some() {
                    return Err(());
                }
                cn = Some(value);
            }
            if value == b"Authenticator Attestation" {
                attestation = true;
            }
        }
    }
    Ok((cn, attestation))
}

fn parse_p256_spki(r: &mut Reader<'_>) -> Result<[u8; 65], ()> {
    let body = r.tlv(0x30)?;
    let mut spki = Reader { b: body, i: 0 };
    let alg = spki.tlv(0x30)?;
    let mut alg_r = Reader { b: alg, i: 0 };
    let id = alg_r.tlv(0x06)?;
    let curve = alg_r.tlv(0x06)?;
    if id != [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]
        || curve != [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]
        || alg_r.i != alg_r.b.len()
    {
        return Err(());
    }
    let bit = spki.tlv(0x03)?;
    if bit.len() != 66 || bit[0] != 0 || bit[1] != 0x04 || spki.i != spki.b.len() {
        return Err(());
    }
    let mut key = [0u8; 65];
    key.copy_from_slice(&bit[1..]);
    Ok(key)
}

fn parse_rsa_signature(r: &mut Reader<'_>) -> Result<[u8; 256], DerError> {
    let bit = r.tlv(0x03).map_err(|_| DerError::Signature)?;
    if bit.first() != Some(&0) {
        return Err(DerError::Signature);
    }
    let raw = &bit[1..];
    let bytes = if raw.len() == 256 {
        raw
    } else if raw.len() == 257 && raw[0] == 0 {
        &raw[1..]
    } else {
        return Err(DerError::Signature);
    };
    let mut out = [0u8; 256];
    out.copy_from_slice(bytes);
    Ok(out)
}

pub fn parse_ecdsa_signature(input: &[u8]) -> Result<([u8; 32], [u8; 32]), ()> {
    let mut r = Reader { b: input, i: 0 };
    let body = r.tlv(0x30)?;
    if r.i != input.len() {
        return Err(());
    }
    let mut pair = Reader { b: body, i: 0 };
    let r_int = pair.tlv(0x02)?;
    let s_int = pair.tlv(0x02)?;
    if pair.i != pair.b.len() {
        return Err(());
    }
    Ok((integer_32(r_int)?, integer_32(s_int)?))
}

fn integer_32(value: &[u8]) -> Result<[u8; 32], ()> {
    if value.is_empty() || value[0] & 0x80 != 0 {
        return Err(());
    }
    let mut start = 0;
    while start + 1 < value.len() && value[start] == 0 {
        start += 1;
    }
    let raw = &value[start..];
    if raw.len() > 32 || raw.iter().all(|byte| *byte == 0) {
        return Err(());
    }
    let mut out = [0u8; 32];
    out[32 - raw.len()..].copy_from_slice(raw);
    Ok(out)
}

fn skip_time(r: &mut Reader<'_>) -> Result<(), ()> {
    let (tag, len) = r.header()?;
    if !matches!(tag, 0x17 | 0x18) {
        return Err(());
    }
    r.take(len)?;
    Ok(())
}

struct Reader<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> Reader<'a> {
    fn rest(&self) -> &'a [u8] {
        &self.b[self.i..]
    }

    fn header(&mut self) -> Result<(u8, usize), ()> {
        let tag = self.u8()?;
        let first = self.u8()?;
        let len = if first < 0x80 {
            first as usize
        } else {
            if first == 0x80 {
                return Err(());
            }
            let n = (first & 0x7f) as usize;
            if n == 0 || n > 3 {
                return Err(());
            }
            let bytes = self.take(n)?;
            if bytes[0] == 0 {
                return Err(());
            }
            let mut value = 0usize;
            for byte in bytes {
                value = (value << 8) | (*byte as usize);
            }
            if value < 128 {
                return Err(());
            }
            value
        };
        Ok((tag, len))
    }

    fn tlv(&mut self, expect: u8) -> Result<&'a [u8], ()> {
        let (tag, len) = self.header()?;
        if tag != expect {
            return Err(());
        }
        self.take(len)
    }

    fn u8(&mut self) -> Result<u8, ()> {
        Ok(self.take(1)?[0])
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], ()> {
        let end = self.i.checked_add(n).ok_or(())?;
        if end > self.b.len() {
            return Err(());
        }
        let out = &self.b[self.i..end];
        self.i = end;
        Ok(out)
    }
}
