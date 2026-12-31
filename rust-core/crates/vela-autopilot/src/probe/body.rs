//! Streaming HTTP/1.1 payload counter for the Autopilot's bounded TLS probe.
//! Stop at the sample threshold; never buffer a response body or its trailers.

#[derive(Debug)]
enum Framing {
    UntilClose,
    Fixed(usize),
    ChunkSize(Vec<u8>),
    ChunkData(usize),
    ChunkCr,
    ChunkLf,
    Complete,
    Invalid,
}

#[derive(Debug)]
pub(super) struct BodyCounter {
    pub(super) bytes: usize,
    framing: Framing,
}

impl BodyCounter {
    pub(super) fn new(headers: &[u8]) -> Self {
        Self {
            bytes: 0,
            framing: Self::framing(headers).unwrap_or(Framing::Invalid),
        }
    }

    fn framing(headers: &[u8]) -> Option<Framing> {
        let header = std::str::from_utf8(headers).ok()?;
        let mut mode = Framing::UntilClose;
        for (name, value) in header
            .lines()
            .skip(1)
            .filter_map(|line| line.split_once(':'))
        {
            let value = value.trim();
            if name.eq_ignore_ascii_case("transfer-encoding") {
                if !matches!(mode, Framing::UntilClose) || !value.eq_ignore_ascii_case("chunked") {
                    return None;
                }
                mode = Framing::ChunkSize(Vec::new());
            } else if name.eq_ignore_ascii_case("content-length") {
                if !matches!(mode, Framing::UntilClose)
                    || !value.bytes().all(|b| b.is_ascii_digit())
                {
                    return None;
                }
                mode = match value.parse().ok()? {
                    0 => Framing::Complete,
                    size => Framing::Fixed(size),
                };
            }
        }
        Some(mode)
    }

    pub(super) fn complete(&self) -> bool {
        matches!(self.framing, Framing::Complete)
    }

    pub(super) fn on_clean_eof(&mut self) {
        if matches!(self.framing, Framing::UntilClose) {
            self.framing = Framing::Complete;
        }
    }

    pub(super) fn invalid(&self) -> bool {
        matches!(self.framing, Framing::Invalid)
    }

    pub(super) fn feed(&mut self, mut input: &[u8]) {
        while let Some(&next) = input.first() {
            match &mut self.framing {
                Framing::Complete | Framing::Invalid => return,
                Framing::UntilClose => {
                    self.bytes += input.len();
                    return;
                }
                Framing::Fixed(remaining) | Framing::ChunkData(remaining) => {
                    let take = input.len().min(*remaining);
                    self.bytes += take;
                    *remaining -= take;
                    input = &input[take..];
                    if *remaining == 0 {
                        self.framing = if matches!(self.framing, Framing::Fixed(_)) {
                            Framing::Complete
                        } else {
                            Framing::ChunkCr
                        };
                    }
                }
                Framing::ChunkSize(line) => {
                    input = &input[1..];
                    if line.len() >= 1024 {
                        self.framing = Framing::Invalid;
                        return;
                    }
                    line.push(next);
                    if next == b'\n' {
                        // A zero-size chunk ends the payload. Trailers never count.
                        self.framing = match chunk_size(line) {
                            Some(0) => Framing::Complete,
                            Some(n) => Framing::ChunkData(n),
                            None => Framing::Invalid,
                        };
                    }
                }
                Framing::ChunkCr if next == b'\r' => {
                    self.framing = Framing::ChunkLf;
                    input = &input[1..];
                }
                Framing::ChunkLf if next == b'\n' => {
                    self.framing = Framing::ChunkSize(Vec::new());
                    input = &input[1..];
                }
                _ => self.framing = Framing::Invalid,
            }
        }
    }
}

fn chunk_size(line: &[u8]) -> Option<usize> {
    let line = line.strip_suffix(b"\r\n")?;
    let hex = line.split(|&b| b == b';').next()?;
    if !hex.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    usize::from_str_radix(std::str::from_utf8(hex).ok()?, 16).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHUNKED: &[u8] = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";

    #[test]
    fn framing_does_not_depend_on_read_boundaries() {
        let raw = b"3;test=yes\r\nabc\r\n4\r\n1234\r\n0\r\nTest: yes\r\n\r\n";
        for n in 1..=raw.len() {
            let mut chunks = BodyCounter::new(CHUNKED);
            let mut fixed = BodyCounter::new(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\n");
            for part in raw.chunks(n) {
                chunks.feed(part);
                fixed.feed(part);
            }
            for counter in [chunks, fixed] {
                assert!(counter.complete());
                assert_eq!(counter.bytes, 7);
            }
        }
    }

    #[test]
    fn partial_chunks_preserve_only_received_payload() {
        let mut body = BodyCounter::new(CHUNKED);
        body.feed(b"7000\r\n");
        body.feed(&[b'X'; 16 * 1024]);
        assert_eq!(body.bytes, 16 * 1024);
        assert!(!body.complete() && !body.invalid());
    }

    #[test]
    fn ambiguous_lengths_and_bad_chunk_headers_are_inconclusive() {
        for value in [
            "-3",
            "+5",
            "1.1",
            "5\r\nContent-Length: 2",
            "5\r\nTransfer-Encoding: chunked",
        ] {
            let raw = format!("HTTP/1.1 200 OK\r\nContent-Length: {value}\r\n\r\n");
            assert!(BodyCounter::new(raw.as_bytes()).invalid());
        }
        for bad in [&b"not-hex\r\n"[..], b"1\r\nx!\n", &[b'a'; 1025]] {
            let mut body = BodyCounter::new(CHUNKED);
            body.feed(bad);
            assert!(body.invalid());
        }
    }
}
