//! The audit log: one JSON line per sign-in, refusal and change, appended to
//! audit.log in the panel's data directory and copied to standard output.
//!
//! A line is synced to disk before the request it records gets its reply, and a
//! line that cannot be written fails that request.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::outbox::{Event, Outbox};
use crate::{clock, files};

/// Whether an audited request was carried out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Outcome {
    Allowed,
    Denied,
}

/// One line of the audit log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    /// RFC 3339 UTC.
    pub time: String,
    /// The admin who acted, or the name someone tried to sign in as.
    pub actor: String,
    /// The address the request came from.
    pub from: String,
    /// What was attempted, as `area.verb`.
    pub action: String,
    pub result: Outcome,
    /// What it applied to and how it went, in words, on one or more lines.
    pub detail: String,
    /// The server of a cluster that recorded it; left out of the line
    /// outside a cluster.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
}

/// A page of the audit log, newest first, and the byte position in the file
/// to request the next older page with, if there is one.
pub type Page = (Vec<Record>, Option<u64>);

/// The open audit log. In a cluster each line names the server that
/// recorded it, and a replica forwards its lines to the primary through its
/// outbox, so the one log every server shares contains them all.
pub struct Audit {
    file: File,
    path: PathBuf,
    /// This server's name in a cluster.
    server: Option<String>,
    /// The outbox a replica's lines go to instead of the file.
    outbox: Option<Outbox>,
}

impl Audit {
    /// Opens `path` for appending, creating it readable by root only.
    pub fn open(path: &Path) -> Result<Audit, String> {
        Ok(Audit {
            file: files::open_private_append(path)?,
            path: path.to_owned(),
            server: None,
            outbox: None,
        })
    }

    /// Names this server in every line from now on, as a member of a
    /// cluster.
    pub fn name_server(&mut self, name: &str) {
        self.server = Some(name.to_owned());
    }

    /// Sends this server's lines to `outbox` from now on, as a replica does.
    pub fn forward_to(&mut self, outbox: Outbox) {
        self.outbox = Some(outbox);
    }

    /// Stops forwarding, as a replica promoted to primary does, and gives
    /// the outbox back.
    pub fn stop_forwarding(&mut self) -> Option<Outbox> {
        self.outbox.take()
    }

    pub fn outbox(&self) -> Option<&Outbox> {
        self.outbox.as_ref()
    }

    pub fn outbox_mut(&mut self) -> Option<&mut Outbox> {
        self.outbox.as_mut()
    }

    /// Opens the file again, after the primary's copy replaced it.
    pub fn reopen(&mut self) -> Result<(), String> {
        self.file = files::open_private_append(&self.path)?;
        Ok(())
    }

    /// The lines this server recorded that its primary has not taken yet,
    /// oldest first.
    fn waiting(&self) -> Vec<Record> {
        match &self.outbox {
            None => Vec::new(),
            Some(outbox) => outbox
                .pending()
                .iter()
                .filter_map(|entry| match &entry.event {
                    Event::Audit { record } => Some(record.clone()),
                    Event::SignedIn { .. }
                    | Event::Mistake { .. }
                    | Event::Sighting { .. }
                    | Event::Ban { .. }
                    | Event::Usage { .. }
                    | Event::PortalPasskey { .. } => None,
                })
                .collect(),
        }
    }

    /// Up to `count` lines and `budget` bytes of them, newest first, from
    /// the lines wholly before byte `before` of the file, or from the newest
    /// when it is none; a line `before` falls inside is left out. The newest
    /// of them comes back whatever its size, so paging always moves. The file
    /// is read backward from `before`, only as far as the page needs.
    pub fn page(&self, before: Option<u64>, count: usize, budget: usize) -> Result<Page, String> {
        self.page_in_blocks(before, count, budget, BLOCK)
    }

    /// `page`, reading `block` bytes at a time.
    fn page_in_blocks(
        &self,
        before: Option<u64>,
        count: usize,
        budget: usize,
        block: usize,
    ) -> Result<Page, String> {
        let failed = |error: std::io::Error| format!("{}: {error}", self.path.display());
        let file = File::open(&self.path).map_err(failed)?;
        let size = file.metadata().map_err(failed)?.len();
        let end = before.map_or(size, |before| before.min(size));
        let mut lines = Backward::new(&file, end, block);
        if end < size {
            // The bytes just before `end` belong to a line that ends at or
            // after it.
            lines.previous().map_err(failed)?;
        }
        let mut page = Vec::new();
        let mut bytes = 0;
        let mut oldest = end;
        let mut older = None;
        while let Some((start, mut line)) = lines.previous().map_err(failed)? {
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            if line.is_empty() {
                continue;
            }
            if page.len() == count || (!page.is_empty() && bytes + line.len() > budget) {
                older = Some(oldest);
                break;
            }
            bytes += line.len();
            oldest = start;
            page.push(line);
        }
        let mut records = page
            .iter()
            .map(|line| {
                serde_json::from_slice(line)
                    .map_err(|error| format!("an audit line could not be read: {error}"))
            })
            .collect::<Result<Vec<Record>, String>>()?;
        if before.is_none() {
            let mut newest = self.waiting();
            newest.reverse();
            newest.append(&mut records);
            records = newest;
        }
        Ok((records, older))
    }

    /// Records one line: appended, synced to disk and copied to standard
    /// output, or on a replica put in the outbox and copied.
    pub fn record(
        &mut self,
        now: u64,
        actor: &str,
        from: &str,
        action: &str,
        result: Outcome,
        detail: &str,
    ) -> Result<(), String> {
        let record = Record {
            time: clock::rfc3339(now),
            actor: actor.to_owned(),
            from: from.to_owned(),
            action: action.to_owned(),
            result,
            detail: detail.to_owned(),
            server: self.server.clone(),
        };
        match self.outbox.as_mut() {
            Some(outbox) => {
                outbox.add(Event::Audit {
                    record: record.clone(),
                })?;
                copy_out(&encode(&record)?)
            }
            None => self.append(&record),
        }
    }

    /// Appends `record`, a line this server recorded or one a replica
    /// forwarded, syncs it to disk and copies it to standard output.
    pub fn append(&mut self, record: &Record) -> Result<(), String> {
        let line = encode(record)?;
        self.file
            .write_all(format!("{line}\n").as_bytes())
            .and_then(|()| self.file.sync_data())
            .map_err(|error| format!("the audit log could not be written: {error}"))?;
        copy_out(&line)
    }
}

fn encode(record: &Record) -> Result<String, String> {
    serde_json::to_string(record)
        .map_err(|error| format!("an audit line could not be encoded: {error}"))
}

fn copy_out(line: &str) -> Result<(), String> {
    writeln!(std::io::stdout(), "audit: {line}")
        .map_err(|error| format!("an audit line could not be copied to standard output: {error}"))
}

/// How many bytes of the audit log a page reads at a time, going backward.
const BLOCK: usize = 64 << 10;

/// The lines of a file before a byte position, newest first, read backward
/// a block at a time. Lines are split at `\n`, which they do not include.
struct Backward<'a> {
    file: &'a File,
    block: usize,
    /// Where in the file `bytes` starts; nothing before it has been read.
    at: u64,
    /// What has been read and not given out, which ends where the next line
    /// given out ends.
    bytes: Vec<u8>,
    /// How many bytes at the end of `bytes` are known to hold no `\n`.
    searched: usize,
    /// Whether the line the file starts with has been given out.
    done: bool,
}

impl<'a> Backward<'a> {
    fn new(file: &'a File, end: u64, block: usize) -> Backward<'a> {
        Backward {
            file,
            block: block.max(1),
            at: end,
            bytes: Vec::new(),
            searched: 0,
            done: false,
        }
    }

    /// The next older line and the position it starts at, or none once the
    /// line the file starts with has been given out.
    fn previous(&mut self) -> std::io::Result<Option<(u64, Vec<u8>)>> {
        if self.done {
            return Ok(None);
        }
        loop {
            let unsearched = self.bytes.len() - self.searched;
            if let Some(newline) = self.bytes[..unsearched]
                .iter()
                .rposition(|&byte| byte == b'\n')
            {
                let line = self.bytes.split_off(newline + 1);
                self.bytes.truncate(newline);
                self.searched = 0;
                return Ok(Some((self.at + newline as u64 + 1, line)));
            }
            self.searched = self.bytes.len();
            if self.at == 0 {
                self.done = true;
                return Ok(Some((0, std::mem::take(&mut self.bytes))));
            }
            let size = (self.block as u64).min(self.at);
            self.at -= size;
            let mut read = vec![0; size as usize];
            let mut file = self.file;
            file.seek(SeekFrom::Start(self.at))?;
            file.read_exact(&mut read)?;
            read.append(&mut self.bytes);
            self.bytes = read;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testdir::TestDir;

    /// Where each line of the file at `path` starts.
    fn line_starts(path: &Path) -> Vec<u64> {
        let text = std::fs::read(path).unwrap();
        let mut starts = vec![0];
        for (at, byte) in text.iter().enumerate() {
            if *byte == b'\n' && at + 1 < text.len() {
                starts.push(at as u64 + 1);
            }
        }
        starts
    }

    /// Every page from the newest back, cut from the whole text at once by
    /// line: the pages the backward reader must give.
    fn pages_of_whole_text(text: &str, count: usize, budget: usize) -> Vec<Vec<Record>> {
        let lines: Vec<&str> = text.lines().filter(|line| !line.is_empty()).collect();
        let mut pages = Vec::new();
        let mut end = lines.len();
        loop {
            let mut start = end;
            let mut bytes = 0;
            while start > 0 && end - start < count {
                let size = lines[start - 1].len();
                if start < end && bytes + size > budget {
                    break;
                }
                bytes += size;
                start -= 1;
            }
            let page = lines[start..end].iter().rev();
            pages.push(
                page.map(|line| serde_json::from_str(line).unwrap())
                    .collect(),
            );
            if start == 0 {
                return pages;
            }
            end = start;
        }
    }

    /// Every page from the newest back, read backward `block` bytes at a time.
    fn pages_read_backward(
        audit: &Audit,
        count: usize,
        budget: usize,
        block: usize,
    ) -> Vec<Vec<Record>> {
        let mut pages = Vec::new();
        let mut before = None;
        loop {
            let (records, older) = audit.page_in_blocks(before, count, budget, block).unwrap();
            pages.push(records);
            match older {
                Some(older) => before = Some(older),
                None => return pages,
            }
        }
    }

    #[test]
    fn pages_match_the_whole_text_at_any_block_size() {
        let dir = TestDir::new();
        let path = dir.path().join("audit.log");
        let mut audit = Audit::open(&path).unwrap();
        for second in 0..120 {
            let index = usize::try_from(second).unwrap();
            if index == 40 {
                append_raw(&path, "\n");
            }
            if index == 80 {
                let record = Record {
                    time: clock::rfc3339(second),
                    actor: "sam".to_owned(),
                    from: "local".to_owned(),
                    action: "test.crlf".to_owned(),
                    result: Outcome::Denied,
                    detail: "written with a carriage return".to_owned(),
                    server: None,
                };
                append_raw(&path, &format!("{}\r\n", encode(&record).unwrap()));
            }
            let detail = format!(
                "{}{}",
                "é".repeat(index * 7 % 40),
                "x".repeat(index * 131 % 600)
            );
            audit
                .record(
                    second,
                    "alex",
                    "local",
                    "test.step",
                    Outcome::Allowed,
                    &detail,
                )
                .unwrap();
        }
        let text = std::fs::read_to_string(&path).unwrap();
        for (count, budget) in [
            (1, usize::MAX),
            (3, usize::MAX),
            (100, usize::MAX),
            (100, 1000),
            (5, 300),
        ] {
            let whole = pages_of_whole_text(&text, count, budget);
            assert!(
                whole.len() > 1,
                "one page of {count} lines and {budget} bytes"
            );
            for block in [1, 2, 3, 7, 64, 4096, BLOCK] {
                assert_eq!(
                    pages_read_backward(&audit, count, budget, block),
                    whole,
                    "{count} lines, {budget} bytes, blocks of {block}"
                );
            }
        }
    }

    /// Appends `text` to the file at `path` as it is.
    fn append_raw(path: &Path, text: &str) {
        let mut file = std::fs::OpenOptions::new().append(true).open(path).unwrap();
        file.write_all(text.as_bytes()).unwrap();
    }

    #[test]
    fn an_empty_log_is_one_empty_page() {
        let dir = TestDir::new();
        let audit = Audit::open(&dir.path().join("audit.log")).unwrap();
        let (records, older) = audit.page(None, 100, usize::MAX).unwrap();
        assert_eq!((records.len(), older), (0, None));
    }

    #[test]
    fn a_last_line_without_its_newline_is_read() {
        let dir = TestDir::new();
        let path = dir.path().join("audit.log");
        let mut audit = Audit::open(&path).unwrap();
        audit
            .record(0, "alex", "local", "test.step", Outcome::Allowed, "first")
            .unwrap();
        let record = Record {
            time: clock::rfc3339(1),
            actor: "alex".to_owned(),
            from: "local".to_owned(),
            action: "test.step".to_owned(),
            result: Outcome::Allowed,
            detail: "last".to_owned(),
            server: None,
        };
        append_raw(&path, &encode(&record).unwrap());
        for block in [1, 5, BLOCK] {
            let (records, older) = audit.page_in_blocks(None, 1, usize::MAX, block).unwrap();
            assert_eq!(records, std::slice::from_ref(&record));
            let (records, end) = audit.page_in_blocks(older, 1, usize::MAX, block).unwrap();
            assert_eq!((records[0].detail.as_str(), end), ("first", None));
        }
    }

    #[test]
    fn a_cursor_inside_a_line_leaves_that_line_out() {
        let dir = TestDir::new();
        let path = dir.path().join("audit.log");
        let mut audit = Audit::open(&path).unwrap();
        for second in 0..3 {
            audit
                .record(
                    second,
                    "alex",
                    "local",
                    "test.step",
                    Outcome::Allowed,
                    "a step",
                )
                .unwrap();
        }
        let starts = line_starts(&path);
        for block in [1, 4, BLOCK] {
            let (records, older) = audit
                .page_in_blocks(Some(starts[2] - 3), 100, usize::MAX, block)
                .unwrap();
            let times: Vec<&str> = records.iter().map(|record| record.time.as_str()).collect();
            assert_eq!(times, ["1970-01-01T00:00:00Z"], "blocks of {block}");
            assert_eq!(older, None);
        }
    }

    #[test]
    fn a_cursor_past_the_end_reads_from_the_end() {
        let dir = TestDir::new();
        let path = dir.path().join("audit.log");
        let mut audit = Audit::open(&path).unwrap();
        for second in 0..2 {
            audit
                .record(
                    second,
                    "alex",
                    "local",
                    "test.step",
                    Outcome::Allowed,
                    "a step",
                )
                .unwrap();
        }
        let size = std::fs::metadata(&path).unwrap().len();
        let (records, older) = audit.page(Some(size + 100), 1, usize::MAX).unwrap();
        assert_eq!(records[0].time, "1970-01-01T00:00:01Z");
        assert_eq!(older, Some(line_starts(&path)[1]));
    }

    #[test]
    fn pages_come_back_newest_first() {
        let dir = TestDir::new();
        let path = dir.path().join("audit.log");
        let mut audit = Audit::open(&path).unwrap();
        for second in 0..5 {
            audit
                .record(
                    second,
                    "alex",
                    "local",
                    "test.step",
                    Outcome::Allowed,
                    "a step",
                )
                .unwrap();
        }
        let (first, older) = audit.page(None, 2, usize::MAX).unwrap();
        let times: Vec<&str> = first.iter().map(|record| record.time.as_str()).collect();
        assert_eq!(times, ["1970-01-01T00:00:04Z", "1970-01-01T00:00:03Z"]);
        assert_eq!(older, Some(line_starts(&path)[3]));
        let (second, older) = audit.page(older, 2, usize::MAX).unwrap();
        assert_eq!(second[0].time, "1970-01-01T00:00:02Z");
        let (last, end) = audit.page(older, 2, usize::MAX).unwrap();
        assert_eq!((last.len(), end), (1, None));
        assert_eq!(last[0].result, Outcome::Allowed);
    }

    #[test]
    fn pages_stop_at_the_byte_budget_but_always_move() {
        let dir = TestDir::new();
        let path = dir.path().join("audit.log");
        let mut audit = Audit::open(&path).unwrap();
        let long = "x".repeat(4000);
        audit
            .record(0, "alex", "local", "test.step", Outcome::Allowed, "short")
            .unwrap();
        audit
            .record(1, &long, "local", "login", Outcome::Denied, "long name")
            .unwrap();
        audit
            .record(2, "alex", "local", "test.step", Outcome::Allowed, "short")
            .unwrap();
        let starts = line_starts(&path);
        let (first, older) = audit.page(None, 100, 1000).unwrap();
        assert_eq!((first.len(), older), (1, Some(starts[2])));
        let (second, older) = audit.page(older, 100, 1000).unwrap();
        assert_eq!((second[0].actor.len(), older), (4000, Some(starts[1])));
        let (last, end) = audit.page(older, 100, 1000).unwrap();
        assert_eq!((last.len(), end), (1, None));
    }

    #[test]
    fn lines_are_appended_as_json() {
        let dir = TestDir::new();
        let path = dir.path().join("audit.log");
        let mut audit = Audit::open(&path).unwrap();
        audit
            .record(
                0,
                "alex",
                "192.168.1.20",
                "login",
                Outcome::Allowed,
                "password only",
            )
            .unwrap();
        audit
            .record(
                60,
                "mallory\n{\"forged\":true}",
                "203.0.113.9",
                "login",
                Outcome::Denied,
                "no admin of that name",
            )
            .unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2, "{text}");
        let first: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(first["time"], "1970-01-01T00:00:00Z");
        assert_eq!(first["actor"], "alex");
        assert_eq!(first["result"], "allowed");
        let second: serde_json::Value = serde_json::from_str(lines[1]).unwrap();
        assert_eq!(second["actor"], "mallory\n{\"forged\":true}");
        assert_eq!(second["result"], "denied");
    }
}
