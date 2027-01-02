//! A small CSV reader (RFC 4180, plus what real exports do: `;` or tab as
//! the separator, bare newlines, line breaks inside quotes).

use zeroize::Zeroizing;

pub(super) type Row = Vec<Zeroizing<String>>;

/// The separator, judged from the header line.
fn separator(text: &str) -> char {
    let line = text.lines().next().unwrap_or("");
    [',', ';', '\t']
        .into_iter()
        .max_by_key(|s| (line.matches(*s).count(), *s == ','))
        .unwrap_or(',')
}

/// Calls `f` for every non-blank row.
pub(super) fn rows<E>(text: &str, mut f: impl FnMut(Row) -> Result<(), E>) -> Result<(), E> {
    let sep = separator(text);
    let mut row: Row = Vec::new();
    let mut cell = Zeroizing::new(String::new());
    let mut quoted = false;
    let mut it = text.chars().peekable();
    while let Some(c) = it.next() {
        if quoted {
            match c {
                '"' if it.peek() == Some(&'"') => {
                    it.next();
                    cell.push('"');
                }
                '"' => quoted = false,
                c => cell.push(c),
            }
            continue;
        }
        match c {
            '"' if cell.is_empty() => quoted = true,
            '\r' if it.peek() == Some(&'\n') => {}
            '\n' | '\r' => {
                row.push(core::mem::take(&mut cell));
                let r = core::mem::take(&mut row);
                if r.iter().any(|c| !c.is_empty()) {
                    f(r)?;
                }
            }
            c if c == sep => row.push(core::mem::take(&mut cell)),
            c => cell.push(c),
        }
    }
    row.push(cell);
    if row.iter().any(|c| !c.is_empty()) {
        f(row)?;
    }
    Ok(())
}

/// Write one row, quoting where needed.
pub(super) fn write_row(out: &mut String, cells: &[&str]) {
    for (i, c) in cells.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let edge = c.starts_with(char::is_whitespace) || c.ends_with(char::is_whitespace);
        if edge || c.contains([',', ';', '\t', '"', '\n', '\r']) {
            out.push('"');
            for ch in c.chars() {
                if ch == '"' {
                    out.push('"');
                }
                out.push(ch);
            }
            out.push('"');
        } else {
            out.push_str(c);
        }
    }
    out.push_str("\r\n");
}
