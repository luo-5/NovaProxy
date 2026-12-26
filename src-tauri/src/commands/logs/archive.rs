//! Bound reads to the snapshot length even while the core appends new entries.
use crate::monitor::sanitize_log_message;
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};

pub(super) fn copy_tail(
    mut source: impl Read + Seek,
    size: u64,
    limit: u64,
    dest: &mut impl Write,
) -> io::Result<()> {
    let start = size.saturating_sub(limit);
    let mut skip_first = false;
    if start > 0 {
        source.seek(SeekFrom::Start(start - 1))?;
        let mut prev = [0];
        source.read_exact(&mut prev)?;
        skip_first = prev[0] != b'\n';
        writeln!(
            dest,
            "[diagnostic export truncated: showing trailing {limit} bytes of {size} bytes]"
        )?;
    }
    let mut reader = BufReader::with_capacity(64 * 1024, source.take(size.min(limit)));
    let mut line = Vec::with_capacity(4096);
    if skip_first {
        reader.skip_until(b'\n')?;
    }
    while reader.read_until(b'\n', &mut line)? != 0 {
        let clean = sanitize_log_message(&String::from_utf8_lossy(&line));
        dest.write_all(clean.as_bytes())?;
        line.clear();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn snapshot_ignores_appends_and_only_discards_partial_lines() {
        let contents = "头部\n记录 password=sample\n";
        let growing = format!("{contents}appended");
        for offset in [1, "头部\n".len()] {
            let mut out = Vec::new();
            copy_tail(
                Cursor::new(growing.as_bytes()),
                contents.len() as u64,
                (contents.len() - offset) as u64,
                &mut out,
            )
            .unwrap();
            let text = String::from_utf8(out).unwrap();
            assert!(text.contains("记录") && !text.contains("sample"));
            assert!(!text.contains("appended") && !text.contains('�'));
        }
    }

    #[test]
    fn a_short_write_must_fail_the_export() {
        let mut storage = [0u8; 2];
        let result = copy_tail(Cursor::new(b"test\n"), 5, 10, &mut &mut storage[..]);
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::WriteZero);
    }
}
