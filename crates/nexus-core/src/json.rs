use crate::Error;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

/// A literal JSON subtree from the bounded parser. Deliberately not `Deserialize`:
/// generic Serde decoding can reinterpret reserved object keys as numbers.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
#[serde(transparent)]
pub struct JsonValue(pub(crate) Value);

impl JsonValue {
    pub fn as_value(&self) -> &Value {
        &self.0
    }
}

pub fn sha256(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

pub const MAX_JSON_DEPTH: usize = 64;
pub const MAX_JSON_NODES: usize = 250_000;
pub const MAX_MANIFEST_BYTES: usize = 4 * 1024 * 1024;

pub fn parse_json(bytes: &[u8]) -> Result<Value, Error> {
    if bytes.len() > MAX_MANIFEST_BYTES {
        return Err(Error::TooLarge);
    }
    parse(bytes, None, MAX_JSON_NODES)
}

pub fn parse_json_artifact_with_limit(bytes: &[u8], max_bytes: usize) -> Result<Value, Error> {
    if bytes.len() > max_bytes {
        return Err(Error::TooLarge);
    }
    parse(bytes, None, 1_000_000)
}

pub(crate) fn parse_upload(bytes: &[u8], document_key: &str) -> Result<Value, Error> {
    parse(bytes, Some(document_key), MAX_JSON_NODES)
}

fn parse(bytes: &[u8], document_key: Option<&str>, nodes: usize) -> Result<Value, Error> {
    let mut p = Parser { rest: bytes, nodes };
    let value = p.value(0, document_key)?;
    p.whitespace();
    if !p.rest.is_empty() {
        return Err(Error::Invalid("trailing JSON data"));
    }
    Ok(value)
}

struct Parser<'a> {
    rest: &'a [u8],
    nodes: usize,
}

impl Parser<'_> {
    fn whitespace(&mut self) {
        while matches!(self.rest.first(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.rest = &self.rest[1..];
        }
    }

    fn take(&mut self, byte: u8) -> bool {
        self.whitespace();
        if let Some(rest) = self.rest.strip_prefix(&[byte]) {
            self.rest = rest;
            true
        } else {
            false
        }
    }

    fn count(&mut self) -> Result<(), Error> {
        self.nodes = self
            .nodes
            .checked_sub(1)
            .ok_or(Error::Invalid("JSON node limit exceeded"))?;
        Ok(())
    }

    fn string(&mut self) -> Result<String, Error> {
        if self.rest.first() != Some(&b'"') {
            return Err(Error::Invalid("expected JSON string"));
        }
        let mut escaped = false;
        for (i, &b) in self.rest.iter().enumerate().skip(1) {
            if !escaped && b == b'"' {
                let (token, rest) = self.rest.split_at(i + 1);
                self.rest = rest;
                return Ok(serde_json::from_slice(token)?);
            }
            escaped = !escaped && b == b'\\';
        }
        Err(Error::Invalid("unterminated JSON string"))
    }

    // Only deserialize scalars with serde_json: its arbitrary-precision
    // representation must never be interpreted as an object in user data.
    fn value(&mut self, depth: usize, document_key: Option<&str>) -> Result<Value, Error> {
        if depth >= MAX_JSON_DEPTH {
            return Err(Error::Invalid("JSON depth limit exceeded"));
        }
        self.count()?;
        self.whitespace();
        Ok(match self.rest.first() {
            Some(b'{') => {
                self.rest = &self.rest[1..];
                let mut values = Map::new();
                if !self.take(b'}') {
                    loop {
                        self.whitespace();
                        self.count()?;
                        let key = self.string()?;
                        if document_key.is_some_and(|doc| key != doc && key != "files") {
                            return Err(Error::Invalid("unexpected upload field"));
                        }
                        if values.contains_key(&key) || !self.take(b':') {
                            return Err(Error::Invalid("duplicate key or missing JSON colon"));
                        }
                        self.whitespace();
                        let value = if document_key == Some(key.as_str())
                            && self.rest.len() > MAX_MANIFEST_BYTES
                        {
                            let full = self.rest;
                            self.rest = &full[..MAX_MANIFEST_BYTES];
                            let value = self.value(depth + 1, None).map_err(|_| Error::TooLarge)?;
                            self.rest = &full[MAX_MANIFEST_BYTES - self.rest.len()..];
                            value
                        } else {
                            self.value(depth + 1, None)?
                        };
                        values.insert(key, value);
                        if self.take(b'}') {
                            break;
                        }
                        if !self.take(b',') {
                            return Err(Error::Invalid("expected JSON object separator"));
                        }
                    }
                }
                Value::Object(values)
            }
            Some(b'[') => {
                self.rest = &self.rest[1..];
                let mut values = Vec::new();
                if !self.take(b']') {
                    loop {
                        values.push(self.value(depth + 1, None)?);
                        if self.take(b']') {
                            break;
                        }
                        if !self.take(b',') {
                            return Err(Error::Invalid("expected JSON array separator"));
                        }
                    }
                }
                Value::Array(values)
            }
            Some(b'"') => Value::String(self.string()?),
            Some(b'-' | b'0'..=b'9' | b't' | b'f' | b'n') => {
                let len = self
                    .rest
                    .iter()
                    .take(4301)
                    .take_while(|b| !matches!(b, b'\t' | b'\n' | b'\r' | b' ' | b',' | b']' | b'}'))
                    .count();
                if len > 4300 {
                    return Err(Error::Invalid("JSON number is too long"));
                }
                let (token, rest) = self.rest.split_at(len);
                self.rest = rest;
                serde_json::from_slice(token)?
            }
            _ => return Err(Error::Invalid("expected JSON value")),
        })
    }
}

fn python_number(number: &serde_json::Number, out: &mut String) -> Result<(), Error> {
    let raw = number.as_str();
    if !raw.contains(['.', 'E', 'e']) {
        out.push_str(if raw == "-0" { "0" } else { raw });
        return Ok(());
    }
    let real = raw
        .parse::<f64>()
        .ok()
        .filter(|v| v.is_finite())
        .ok_or(Error::Invalid("non-finite JSON number"))?;
    let mut buffer = ryu::Buffer::new();
    let printed = buffer.format_finite(real);
    let (mantissa, exponent) = printed
        .split_once('e')
        .map_or((printed, 0), |(mantissa, e)| {
            (mantissa, e.parse::<i32>().expect("Ryu exponent"))
        });
    let unsigned = mantissa.trim_start_matches('-');
    let whole = unsigned.find('.').unwrap_or(unsigned.len());
    let digits: String = unsigned.chars().filter(|c| *c != '.').collect();
    let significant = digits.trim_start_matches('0');
    if significant.is_empty() {
        out.push_str(if real.is_sign_negative() {
            "-0.0"
        } else {
            "0.0"
        });
        return Ok(());
    }
    let scientific = whole as i32 - (digits.len() - significant.len()) as i32 - 1 + exponent;
    let significant = significant.trim_end_matches('0');
    if real.is_sign_negative() {
        out.push('-');
    }
    if !(-4..16).contains(&scientific) {
        out.push_str(&significant[..1]);
        if significant.len() > 1 {
            out.push('.');
            out.push_str(&significant[1..]);
        }
        use std::fmt::Write;
        write!(out, "e{scientific:+03}").expect("writing to string");
    } else if scientific < 0 {
        out.push_str("0.");
        out.extend(std::iter::repeat_n('0', (-scientific - 1) as usize));
        out.push_str(significant);
    } else {
        let point = scientific as usize + 1;
        if point >= significant.len() {
            out.push_str(significant);
            out.extend(std::iter::repeat_n('0', point - significant.len()));
            out.push_str(".0");
        } else {
            out.push_str(&significant[..point]);
            out.push('.');
            out.push_str(&significant[point..]);
        }
    }
    Ok(())
}

pub fn canonical_json_bytes(value: &Value) -> Result<Vec<u8>, Error> {
    canonical_json_bytes_limit(value, usize::MAX)
}

pub fn canonical_json_bytes_limit(value: &Value, limit: usize) -> Result<Vec<u8>, Error> {
    fn indent(out: &mut String, depth: usize) {
        out.push('\n');
        out.extend(std::iter::repeat_n(' ', depth * 2));
    }
    fn write(value: &Value, out: &mut String, depth: usize, limit: usize) -> Result<(), Error> {
        if out.len() >= limit {
            return Err(Error::TooLarge);
        }
        match value {
            Value::Array(items) if !items.is_empty() => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i != 0 {
                        out.push(',');
                    }
                    indent(out, depth + 1);
                    write(item, out, depth + 1, limit)?;
                }
                indent(out, depth);
                out.push(']');
            }
            Value::Object(map) if !map.is_empty() => {
                out.push('{');
                let mut keys: Vec<_> = map.keys().collect();
                keys.sort_unstable();
                for (i, key) in keys.into_iter().enumerate() {
                    if i != 0 {
                        out.push(',');
                    }
                    indent(out, depth + 1);
                    out.push_str(&serde_json::to_string(key)?);
                    out.push_str(": ");
                    write(&map[key], out, depth + 1, limit)?;
                }
                indent(out, depth);
                out.push('}');
            }
            Value::Number(num) => python_number(num, out)?,
            _ => out.push_str(&serde_json::to_string(value)?),
        }
        Ok(())
    }
    let mut output = String::new();
    write(value, &mut output, 0, limit)?;
    if output.len() >= limit {
        return Err(Error::TooLarge);
    }
    output.push('\n');
    Ok(output.into_bytes())
}
