use super::*;
use crate::csv;

fn norm(s: &str) -> String {
    s.to_lowercase().chars().filter(char::is_ascii_alphanumeric).collect()
}

const COLUMNS: [&str; 9] = [
    "name title itemname account accountname sitename entry label service site",
    "url website websiteaddress weburl loginuri loginurl uri hostname address origin webaddress domain urls matchurl websites",
    "username login loginusername user loginname userid username1 loginid usernameorid",
    "email emailaddress mail loginemail emailusername email1",
    "password loginpassword pass pwd passphrase password1",
    "notes note extra comments comment memo description remarks",
    "totp otpauth otp logintotp otpsecret onetimepassword 2fa totpsecret authenticator mfa otpurl totpuri twofactor authenticatorkey",
    "folder group grouping category vault foldername path",
    "type itemtype kind",
];

const IGNORED: &str = " favorite fav created createtime modifytime modified updated lastmodified lastused timecreated timelastused \
    timepasswordchanged guid httprealm formactionorigin reprompt archived deleted datecreated datemodified timespent passwordmodified \
    lastmodifiedtime creationtime id uuid usecount color tags autologin sharedfolder icon customicon modifieddate createdat updatedat \
    state trashed shared ";

const NO_LOGIN: &str = " note securenote creditcard card identity bankaccount alias cryptowallet wifi document sshkey custom passport \
    driverlicense softwarelicense apicredential server database reward membership ";

fn has(list: &str, word: &str) -> bool {
    !word.is_empty() && list.contains(&format!(" {word} "))
}

pub fn parse(text: &str) -> Result<Found> {
    let rows = [',', ';', '\t'].into_iter().map(|s| csv::table(text, s)).find(|r| r.first().is_some_and(|h| h.len() >= 2));
    let Some((header, rows)) = rows.as_ref().and_then(|r| r.split_first()).filter(|(_, r)| !r.is_empty()) else {
        bail!("this file is not a password export that can be recognised");
    };
    let names: Vec<String> = header.iter().map(|h| norm(h)).collect();
    let mut used = Vec::new();
    let columns = COLUMNS.map(|list| {
        let at = list.split(' ').filter_map(|n| names.iter().position(|h| h == n)).find(|i| !used.contains(i));
        used.extend(at);
        at
    });
    if columns[4].is_none() && columns[6].is_none() {
        bail!("this file has no password or one-time code column");
    }
    let mut out = Found::new(format_of(&names));
    let mut other = 0;
    for row in rows {
        let [title, url, username, email, password, notes, code, folder, kind] =
            columns.map(|c| c.and_then(|i| row.get(i)).map(|s| s.trim().to_string()).unwrap_or_default());
        if has(NO_LOGIN, &norm(&kind)) {
            other += 1;
            continue;
        }
        let urls = url.split(['\n', '\r', ' ']).filter(|u| !u.is_empty()).map(str::to_string).collect();
        let mut a = Account { title, username, email, password, notes, folder, urls, ..Default::default() };
        if let Some((t, site, user)) = totp(&code) {
            a.totp = Some(t);
            if a.title.is_empty() {
                a.title = site;
            }
            if a.login().is_empty() {
                named(&mut a, &user);
            }
        }
        for (i, value) in row.iter().enumerate().filter(|(i, v)| !used.contains(i) && !v.trim().is_empty()) {
            if let Some(name) = header.get(i).map(|h| h.trim()).filter(|h| !h.is_empty() && !has(IGNORED, &names[i])) {
                a.fields.push(Field { name: name.into(), value: value.trim().into() });
            }
        }
        if !a.password.is_empty() || a.totp.is_some() || !a.login().is_empty() {
            out.accounts.push(a);
        }
    }
    out.skip(other, " (notes, cards, identities)");
    Ok(out)
}

fn format_of(names: &[String]) -> &'static str {
    let has = |list: &str| list.split(' ').all(|n| names.iter().any(|h| h == n));
    match () {
        () if has("loginuri loginpassword") => "Bitwarden",
        () if has("otpauth title url archived") => "1Password",
        () if has("otpauth title url") => "Apple Passwords",
        () if has("createtime vault email") => "Proton Pass",
        () if has("grouping fav") => "LastPass",
        () if has("httprealm") => "Firefox",
        () if has("otpsecret category") => "Dashlane",
        () if has("loginname website") => "KeePass",
        () if has("websiteaddress shared") || has("folder title login websiteaddress") => "Keeper",
        () if has("name url username password note") => "Chrome, Edge or Brave",
        () => "CSV",
    }
}
