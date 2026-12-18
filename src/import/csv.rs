//! Minimal RFC 4180 reader for password-manager CSV exports. Every cell may hold a secret, so
//! cells are wiped on drop.

use zeroize::Zeroizing;

use crate::error::{Error, Result};

/// One record: its cells in file order.
pub(super) type Record = Vec<Zeroizing<String>>;

/// Split `text` into records. Handles quoted cells (with `""`, commas and line breaks) and CR, LF
/// or CRLF endings; blank lines are dropped. An unterminated quoted cell is [`Error::Corrupted`].
pub(super) fn records(text: &str) -> Result<Vec<Record>> {
    let mut out: Vec<Record> = Vec::new();
    let mut record: Record = Vec::new();
    // Sized up front so growing a cell never leaves unwiped copies of a secret behind.
    let mut cell = Zeroizing::new(String::new());
    let mut quoted = false;
    let mut chars = text.chars().peekable();

    while let Some(c) = chars.next() {
        if quoted {
            match c {
                '"' if chars.peek() == Some(&'"') => {
                    chars.next();
                    push(&mut cell, '"');
                }
                '"' => quoted = false,
                _ => push(&mut cell, c),
            }
            continue;
        }
        match c {
            // A quote only opens a quoted cell at its start; elsewhere it is literal.
            '"' if cell.is_empty() => quoted = true,
            ',' => record.push(core::mem::take(&mut cell)),
            '\r' | '\n' => {
                if c == '\r' && chars.peek() == Some(&'\n') {
                    chars.next();
                }
                finish(&mut out, &mut record, &mut cell);
            }
            _ => push(&mut cell, c),
        }
    }
    if quoted {
        return Err(Error::Corrupted);
    }
    finish(&mut out, &mut record, &mut cell);
    Ok(out)
}

fn push(cell: &mut Zeroizing<String>, c: char) {
    if cell.len() + c.len_utf8() > cell.capacity() {
        let mut bigger = Zeroizing::new(String::with_capacity((cell.capacity() * 2).max(64)));
        bigger.push_str(cell);
        *cell = bigger;
    }
    cell.push(c);
}

fn finish(out: &mut Vec<Record>, record: &mut Record, cell: &mut Zeroizing<String>) {
    if record.is_empty() && cell.is_empty() {
        return;
    }
    record.push(core::mem::take(cell));
    out.push(core::mem::take(record));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(text: &str) -> Vec<Vec<String>> {
        records(text)
            .expect("valid csv")
            .iter()
            .map(|r| r.iter().map(|c| c.to_string()).collect())
            .collect()
    }

    #[test]
    fn reads_quoted_cells_with_commas_quotes_and_line_breaks() {
        let rows = read("a,b\r\n\"x,y\",\"say \"\"hi\"\"\nsecond line\"\r\n");
        assert_eq!(
            rows,
            [vec!["a", "b"], vec!["x,y", "say \"hi\"\nsecond line"]]
        );
    }

    #[test]
    fn handles_lone_endings_empty_cells_blank_lines_and_missing_final_newline() {
        let rows = read("a,b\n\n,\rc,d");
        assert_eq!(rows, [vec!["a", "b"], vec!["", ""], vec!["c", "d"]]);
    }

    #[test]
    fn keeps_literal_quotes_inside_unquoted_cells_and_long_cells() {
        let long = "é".repeat(500);
        let rows = read(&format!("5\" disk,{long}"));
        assert_eq!(rows, [vec!["5\" disk".to_string(), long]]);
    }

    #[test]
    fn rejects_an_unterminated_quote() {
        assert_eq!(records("a,\"b\nc").err(), Some(Error::Corrupted));
    }
}
