//! Bound reads to the snapshot length even while the core appends new entries.
use crate::monitor::{redact_json_value, sanitize_log_message};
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
        // Re-scrub JSONL entries as objects. A text pass over escaped YAML inside
        // `message` can turn an escaped quote into an unescaped quote, breaking JSON.
        if let Some(mut event) = line
            .starts_with(b"{")
            .then(|| serde_json::from_slice::<serde_json::Value>(&line).ok())
            .flatten()
        {
            redact_json_value(&mut event);
            serde_json::to_writer(&mut *dest, &event)?;
            writeln!(dest)?;
        } else {
            let clean = sanitize_log_message(&String::from_utf8_lossy(&line));
            dest.write_all(clean.as_bytes())?;
        }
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

    #[test]
    fn rotating_logs_export_all_sanitized_records() {
        use crate::monitor::{list_log_files, LogRingBuffer, LogStream, PersistentLogWriter};
        use std::time::Instant;
        let dir = std::env::temp_dir().join(format!("logs-{}", uuid::Uuid::new_v4()));
        let ring = LogRingBuffer::new(2000);
        ring.attach_file_writer(PersistentLogWriter::open(&dir).unwrap());
        let fields = [
            "password=synthetic-only",
            "Authorization: Bearer synthetic-only",
            "socks5://synthetic-only@host:1080",
            "https://example.org/api?token=synthetic-only",
        ];
        let padding = "z".repeat(400);
        let start = Instant::now();
        for i in 0..10_000 {
            let row = ring.push(
                None,
                LogStream::System,
                format!("{i} {padding} {}", fields[i % fields.len()]),
            );
            assert!(!row.message.contains("synthetic-only"));
            if i % 1000 == 999 {
                ring.flush_file_writer();
            }
        }
        println!("scale rotate-10000 {:?}", start.elapsed());
        assert_eq!(ring.len(), 2000);

        let start = Instant::now();
        let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        let files = list_log_files(&dir);
        for log in &files {
            zip.start_file(&log.name, opts).unwrap();
            copy_tail(
                std::fs::File::open(dir.join(&log.name)).unwrap(),
                log.size_bytes,
                8 * 1024 * 1024,
                &mut zip,
            )
            .unwrap();
        }
        let zip = zip.finish().unwrap();
        println!(
            "scale archive-10000 {:?} {} files {} bytes",
            start.elapsed(),
            files.len(),
            zip.get_ref().len()
        );
        let mut archive = zip::ZipArchive::new(zip).unwrap();
        let mut counts = [0; 2];
        for i in 0..archive.len() {
            let mut member = archive.by_index(i).unwrap();
            let mut text = String::new();
            member.read_to_string(&mut text).unwrap();
            assert!(!text.contains("synthetic-only"));
            counts[usize::from(member.name().ends_with(".jsonl"))] += text.lines().count();
        }
        assert_eq!(counts, [10_000, 10_000]);
        drop(ring);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
