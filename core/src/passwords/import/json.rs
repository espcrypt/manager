use super::*;
use serde_json::Value;

const NO_LOGINS: &str = " (notes, cards, identities)";

/// The text at a path such as "overview/url".
fn text(v: &Value, path: &str) -> String {
    match at(v, path) {
        Value::String(s) => s.trim().into(),
        Value::Number(n) => n.to_string(),
        _ => String::new(),
    }
}

fn at<'a>(v: &'a Value, path: &str) -> &'a Value {
    path.split('/').fold(v, |v, k| &v[k])
}

fn list<'a>(v: &'a Value, path: &str) -> impl Iterator<Item = &'a Value> {
    at(v, path).as_array().into_iter().flatten()
}

fn field(v: &Value, name: &str, value: &str) -> Option<Field> {
    let f = Field { name: text(v, name), value: text(v, value) };
    (!f.name.is_empty()).then_some(f)
}

pub fn parse(data: &str) -> Result<Found> {
    let Ok(mut root) = serde_json::from_str::<Value>(data) else { bail!("this file is not valid JSON") };
    if root.is_array() {
        root = serde_json::json!({ "items": root });
    }
    if root["encrypted"] == true {
        bail!("this export is encrypted; export it again without encryption");
    }
    let has = |k: &str| !root[k].is_null();
    Ok(if has("vaults") && !has("accounts") {
        proton(&root)
    } else if has("accounts") {
        one_password(&root)
    } else if has("AUTHENTIFIANT") {
        dashlane(&root)
    } else if has("db") || has("services") {
        authenticators(&root)
    } else {
        match list(&root, "items").next().filter(|i| i.is_object()) {
            Some(i) if !i["fields"].is_null() && i["login"].is_null() => enpass(&root),
            Some(_) => bitwarden(&root),
            None => bail!("this JSON file is not a password export that can be recognised"),
        }
    })
}

fn bitwarden(root: &Value) -> Found {
    let mut out = Found::new("Bitwarden");
    let folders: HashMap<String, String> = list(root, "folders").map(|f| (text(f, "id"), text(f, "name"))).collect();
    let mut other = 0;
    for item in list(root, "items").filter(|i| i.is_object()) {
        let login = &item["login"];
        if !login.is_object() {
            other += 1;
            continue;
        }
        let username = text(login, "username");
        out.accounts.push(Account {
            title: text(item, "name"),
            notes: text(item, "notes"),
            folder: folders.get(&text(item, "folderId")).cloned().unwrap_or_default(),
            email: if username.contains('@') { username.clone() } else { String::new() },
            username,
            password: text(login, "password"),
            urls: list(login, "uris").map(|u| text(u, "uri")).filter(|u| !u.is_empty()).collect(),
            totp: only_totp(&text(login, "totp")),
            fields: list(item, "fields").filter_map(|f| field(f, "name", "value")).collect(),
            ..Default::default()
        });
    }
    out.skip(other, NO_LOGINS);
    out
}

fn proton(root: &Value) -> Found {
    let mut out = Found::new("Proton Pass");
    let mut other = 0;
    let mut vaults: Vec<(&String, &Value)> = root["vaults"].as_object().into_iter().flatten().collect();
    vaults.sort_by_key(|(k, _)| *k);
    for (_, vault) in vaults {
        // State 2 is in the trash.
        for item in list(vault, "items").filter(|i| i.is_object() && i["state"] != 2) {
            let data = &item["data"];
            if text(data, "type") != "login" {
                other += 1;
                continue;
            }
            let c = &data["content"];
            let mut a = Account {
                title: text(data, "metadata/name"),
                notes: text(data, "metadata/note"),
                folder: text(vault, "name"),
                password: text(c, "password"),
                username: first(&text(c, "itemUsername"), &text(c, "username")).into(),
                email: text(c, "itemEmail"),
                urls: list(c, "urls").filter_map(|u| u.as_str()).filter(|u| !u.is_empty()).map(Into::into).collect(),
                totp: only_totp(&text(c, "totpUri")),
                fields: list(data, "extraFields").filter_map(|f| field(f, "fieldName", "data/content")).collect(),
                ..Default::default()
            };
            if a.email.is_empty() && a.username.contains('@') {
                a.email = std::mem::take(&mut a.username);
            }
            out.accounts.push(a);
        }
    }
    out.skip(other, " (notes, cards, identities, aliases)");
    out
}

fn one_password(root: &Value) -> Found {
    let mut out = Found::new("1Password");
    let mut other = 0;
    for vault in list(root, "accounts").flat_map(|a| list(a, "vaults")) {
        for item in list(vault, "items") {
            if text(item, "categoryUuid") != "001" {
                other += 1;
                continue;
            }
            let url = text(item, "overview/url");
            let more = list(item, "overview/urls").map(|u| text(u, "url")).filter(|u| *u != url);
            let mut a = Account {
                title: text(item, "overview/title"),
                folder: text(vault, "attrs/name"),
                notes: text(item, "details/notesPlain"),
                urls: std::iter::once(url.clone()).chain(more).filter(|u| !u.is_empty()).collect(),
                ..Default::default()
            };
            for f in list(item, "details/loginFields") {
                match text(f, "designation").as_str() {
                    "username" => a.username = text(f, "value"),
                    "password" => a.password = text(f, "value"),
                    _ => {}
                }
            }
            for f in list(item, "details/sections").flat_map(|s| list(s, "fields")) {
                let (code, value) = (text(f, "value/totp"), text(f, "value/string"));
                if !code.is_empty() {
                    a.totp = only_totp(&code).or(a.totp);
                } else if !value.is_empty() {
                    a.fields.extend(field(f, "title", "value/string"));
                }
            }
            if a.username.contains('@') {
                a.email = a.username.clone();
            }
            out.accounts.push(a);
        }
    }
    out.skip(other, "");
    out
}

fn dashlane(root: &Value) -> Found {
    let mut out = Found::new("Dashlane");
    for i in list(root, "AUTHENTIFIANT") {
        let site = first(&text(i, "domain"), &text(i, "url")).to_string();
        out.accounts.push(Account {
            title: text(i, "title"),
            username: first(&text(i, "login"), &text(i, "secondaryLogin")).into(),
            email: text(i, "email"),
            password: text(i, "password"),
            notes: text(i, "note"),
            urls: Some(site).filter(|s| !s.is_empty()).into_iter().collect(),
            totp: only_totp(&text(i, "otpSecret")),
            ..Default::default()
        });
    }
    out
}

fn enpass(root: &Value) -> Found {
    let mut out = Found::new("Enpass");
    let mut other = 0;
    for item in list(root, "items") {
        if !["", "login", "password"].contains(&text(item, "category").as_str()) {
            other += 1;
            continue;
        }
        let mut a = Account { title: text(item, "title"), notes: text(item, "note"), ..Default::default() };
        for f in list(item, "fields") {
            let value = text(f, "value");
            match text(f, "type").as_str() {
                _ if value.is_empty() => {}
                "username" => a.username = value,
                "email" => a.email = value,
                "password" => a.password = value,
                "url" => a.urls.push(value),
                "totp" => a.totp = only_totp(&value).or(a.totp),
                _ => a.fields.extend(field(f, "label", "value")),
            }
        }
        out.accounts.push(a);
    }
    out.skip(other, "");
    out
}

/// Aegis and 2FAS.
fn authenticators(root: &Value) -> Found {
    let mut out = Found::new("Authenticator export");
    let mut add = |issuer: String, name: String, secret: String, v: &Value, algorithm: &str| {
        if secret.is_empty() {
            return;
        }
        let n = |k: &str, usual: i64| v[k].as_f64().filter(|n| *n > 0.0).map_or(usual, |n| n as i64);
        let t = Totp { secret, algorithm: text(v, algorithm), digits: n("digits", 6), period: n("period", 30) };
        let mut a = Account { title: first(&issuer, &name).into(), totp: Some(t), ..Default::default() };
        if name != a.title {
            named(&mut a, &name);
        }
        out.accounts.push(a);
    };
    for e in list(root, "db/entries").filter(|e| ["", "totp"].contains(&text(e, "type").as_str())) {
        add(text(e, "issuer"), text(e, "name"), text(e, "info/secret"), &e["info"], "algo");
    }
    for s in list(root, "services") {
        let issuer = first(&text(s, "otp/issuer"), &text(s, "name")).to_string();
        add(issuer, text(s, "otp/account"), text(s, "secret"), &s["otp"], "algorithm");
    }
    if out.accounts.is_empty() && !root["db"].is_null() {
        out.skipped.push("the file is encrypted".into());
    }
    out
}
