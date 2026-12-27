/*
Copyright (c) 2016  whitequark <whitequark@whitequark.org>
Permission is hereby granted, free of charge, to any
person obtaining a copy of this software and associated
documentation files (the "Software"), to deal in the
Software without restriction, including without
limitation the rights to use, copy, modify, merge,
publish, distribute, sublicense, and/or sell copies of
the Software, and to permit persons to whom the Software
is furnished to do so, subject to the following
conditions:
The above copyright notice and this permission notice
shall be included in all copies or substantial portions
of the Software.
THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF
ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED
TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A
PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT
SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION
OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR
IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
DEALINGS IN THE SOFTWARE.
*/

use std::io::{Read, Result};
use tokio::io::{AsyncRead, AsyncReadExt};

pub struct ZlibReader<'a> {
    decompressor: flate2::Decompress,
    input: &'a [u8],
}

impl<'a> ZlibReader<'a> {
    pub fn new(decompressor: flate2::Decompress, input: &'a [u8]) -> ZlibReader<'a> {
        ZlibReader {
            decompressor,
            input,
        }
    }

    pub fn into_inner(self) -> Result<flate2::Decompress> {
        if self.input.is_empty() {
            Ok(self.decompressor)
        } else {
            Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "leftover zlib byte data",
            ))
        }
    }

    pub fn read_u8(&mut self) -> std::io::Result<u8> {
        let mut buf = [0; 1];
        self.read_exact(&mut buf)?;
        Ok(buf[0])
    }
}

/// PartnerIT: the compressed bytes that are read, and the inflated ones that are made, in one step.
const PIECE: usize = 16 * 1024;

/// PartnerIT: a rectangle's zlib data, read and inflated in pieces while its tiles are decoded, so that what a server sends
/// is never held as a whole.
pub struct ZlibStream<'a, S> {
    decompressor: flate2::Decompress,
    input: &'a mut S,
    /// The compressed bytes of the rectangle not read yet.
    left: usize,
    compressed: Vec<u8>,
    inflated: Vec<u8>,
    /// How much of `inflated` is decoded.
    at: usize,
}

impl<'a, S: AsyncRead + Unpin> ZlibStream<'a, S> {
    pub fn new(decompressor: flate2::Decompress, input: &'a mut S, left: usize) -> Self {
        ZlibStream {
            decompressor,
            input,
            left,
            compressed: Vec::new(),
            inflated: Vec::new(),
            at: 0,
        }
    }

    /// Inflates until `size` bytes are ready, or there are no more.
    pub async fn fill(&mut self, size: usize) -> Result<()> {
        self.inflated.drain(..self.at);
        self.at = 0;
        while self.inflated.len() < size {
            if self.compressed.is_empty() && self.left > 0 {
                self.compressed.resize(self.left.min(PIECE), 0);
                self.input.read_exact(&mut self.compressed).await?;
                self.left -= self.compressed.len();
            }
            // Also without compressed bytes: the decompressor may hold more than it had room to give.
            let start = self.inflated.len();
            self.inflated.resize(start + PIECE, 0);
            let mut unread = self.compressed.as_slice();
            let produced = inflate(&mut self.decompressor, &mut unread, &mut self.inflated[start..])?;
            let consumed = self.compressed.len() - unread.len();
            self.compressed.drain(..consumed);
            self.inflated.truncate(start + produced);
            if produced == 0 && consumed == 0 {
                break;
            }
        }
        Ok(())
    }

    /// The decompressor for the next rectangle, when all the data of this one was used.
    pub async fn into_inner(mut self) -> Result<flate2::Decompress> {
        let used = self.at == self.inflated.len();
        // What is left may be the end of a block, which gives nothing.
        self.fill(1).await?;
        if used && self.inflated.is_empty() && self.left == 0 && self.compressed.is_empty() {
            Ok(self.decompressor)
        } else {
            Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "leftover zlib byte data",
            ))
        }
    }

    pub fn read_u8(&mut self) -> std::io::Result<u8> {
        let mut buf = [0; 1];
        self.read_exact(&mut buf)?;
        Ok(buf[0])
    }

    #[cfg(test)]
    pub fn held(&self) -> usize {
        self.compressed.capacity() + self.inflated.capacity()
    }
}

/// What [`ZlibStream::fill`] made ready.
impl<S> Read for ZlibStream<'_, S> {
    fn read(&mut self, output: &mut [u8]) -> std::io::Result<usize> {
        let ready = &self.inflated[self.at..];
        let n = ready.len().min(output.len());
        output[..n].copy_from_slice(&ready[..n]);
        self.at += n;
        Ok(n)
    }
}

impl Read for ZlibReader<'_> {
    fn read(&mut self, output: &mut [u8]) -> std::io::Result<usize> {
        inflate(&mut self.decompressor, &mut self.input, output)
    }
}

fn inflate(
    decompressor: &mut flate2::Decompress,
    input: &mut &[u8],
    output: &mut [u8],
) -> std::io::Result<usize> {
    let in_before = decompressor.total_in();
    let out_before = decompressor.total_out();
    let result = decompressor.decompress(input, output, flate2::FlushDecompress::None);
    let consumed = (decompressor.total_in() - in_before) as usize;
    let produced = (decompressor.total_out() - out_before) as usize;

    *input = &input[consumed..];
    match result {
        Ok(flate2::Status::Ok) => Ok(produced),
        Ok(flate2::Status::BufError) => Ok(0),
        Err(error) => Err(std::io::Error::new(std::io::ErrorKind::InvalidData, error)),
        Ok(flate2::Status::StreamEnd) => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "zlib stream end",
        )),
    }
}
