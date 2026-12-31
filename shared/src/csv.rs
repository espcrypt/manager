/// The rows of a table in text. A quote in the wrong place is just a quote.
pub fn table(text: &str, separator: char) -> Vec<Vec<String>> {
    let text = text.replace("\r\n", "\n");
    let mut rows = Vec::new();
    let mut rest = text.as_str();
    while !rest.is_empty() {
        if let Some(r) = rest.strip_prefix('\n') {
            rest = r;
            continue;
        }
        let mut row = Vec::new();
        loop {
            let (field, r) = field(rest, separator);
            row.push(field);
            rest = r;
            match rest.strip_prefix(separator) {
                Some(r) => rest = r,
                None => break,
            }
        }
        rest = rest.strip_prefix('\n').unwrap_or(rest);
        rows.push(row);
    }
    rows
}

fn field(s: &str, separator: char) -> (String, &str) {
    let ends = |s: &str| s.is_empty() || s.starts_with(separator) || s.starts_with('\n');
    let Some(mut rest) = s.strip_prefix('"') else {
        let at = s.find([separator, '\n']).unwrap_or(s.len());
        return (s[..at].to_string(), &s[at..]);
    };
    let mut out = String::new();
    while let Some(at) = rest.find('"') {
        out.push_str(&rest[..at]);
        rest = &rest[at + 1..];
        if ends(rest) {
            return (out, rest);
        }
        out.push('"');
        rest = rest.strip_prefix('"').unwrap_or(rest);
    }
    out.push_str(rest);
    (out, "")
}
