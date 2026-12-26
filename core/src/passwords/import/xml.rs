use super::*;
use roxmltree::Node;

fn child<'a>(n: Node<'a, '_>, name: &str) -> &'a str {
    n.children().find(|c| c.has_tag_name(name)).and_then(|c| c.text()).unwrap_or("").trim()
}

/// An export of KeePass.
pub fn parse(text: &str) -> Result<Found> {
    let doc = roxmltree::Document::parse(text).ok();
    let root = doc.as_ref().and_then(|d| d.root_element().children().find(|n| n.has_tag_name("Root")));
    let Some(root) = root.filter(|r| r.children().any(|c| c.has_tag_name("Group"))) else {
        bail!("this XML file is not a KeePass export");
    };
    let mut out = Found::new("KeePass");
    for g in root.children().filter(|c| c.has_tag_name("Group")) {
        group(g, "", &mut out);
    }
    Ok(out)
}

fn group(g: Node, path: &str, out: &mut Found) {
    if same(child(g, "Name"), "recycle bin") {
        return;
    }
    for e in g.children().filter(|c| c.has_tag_name("Entry")) {
        let mut a = Account { folder: path.into(), ..Default::default() };
        for s in e.children().filter(|c| c.has_tag_name("String")) {
            let (key, v) = (child(s, "Key"), child(s, "Value").to_string());
            match key {
                _ if v.is_empty() => {}
                "Title" => a.title = v,
                "UserName" => a.username = v,
                "Password" => a.password = v,
                "URL" => a.urls.push(v),
                "Notes" => a.notes = v,
                "otp" | "TimeOtp-Secret-Base32" | "TOTP Seed" => a.totp = only_totp(&v).or(a.totp),
                _ => a.fields.push(Field { name: key.into(), value: v }),
            }
        }
        if a.username.contains('@') {
            a.email = a.username.clone();
        }
        if !a.password.is_empty() || a.totp.is_some() || !a.username.is_empty() {
            out.accounts.push(a);
        }
    }
    for sub in g.children().filter(|c| c.has_tag_name("Group")) {
        let name = child(sub, "Name");
        group(sub, &if path.is_empty() { name.to_string() } else { format!("{path} / {name}") }, out);
    }
}
