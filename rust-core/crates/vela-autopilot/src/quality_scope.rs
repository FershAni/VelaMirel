//! A connection key is for matching an active engine. Only a scoped provider
//! pseudonym can carry a suggestion between Android connection handles.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Scope {
    Provider,
    Connection,
    Invalid,
    Legacy,
}

pub(crate) fn scope(link: &str, tag: &str) -> Scope {
    let mut fields = tag.split(':');
    let kind = match fields.next() {
        Some("p1") => Scope::Provider,
        Some("s1") => Scope::Connection,
        _ => return Scope::Legacy,
    };
    let (Some(transport), Some(owner), Some(hash), None) =
        (fields.next(), fields.next(), fields.next(), fields.next())
    else {
        return Scope::Invalid;
    };
    let valid_transport = match transport {
        "cell" => link.starts_with("cell_"),
        "wifi" => link.starts_with("wifi_"),
        "ethernet" | "other" => kind == Scope::Connection && link.starts_with("wifi_"),
        _ => false,
    };
    if valid_transport
        && matches!(owner, "vpn" | "standalone")
        && link
            .rsplit_once('_')
            .is_some_and(|(_, suffix)| suffix == owner)
        && hash.len() == 64
        && hash
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    {
        kind
    } else {
        Scope::Invalid
    }
}

pub(crate) fn public_tag(tag: &str) -> &str {
    let tag = tag.trim();
    if tag.starts_with("p1:") || tag.starts_with("s1:") {
        match tag.split(':').nth(1) {
            Some("wifi") => "wifi",
            Some("cell") => "mobile",
            Some("ethernet") => "ethernet",
            _ => "unknown",
        }
    } else {
        tag
    }
}

pub(crate) fn legacy_compatible(a: &str, b: &str) -> bool {
    fn owner(link: &str) -> Option<&str> {
        link.rsplit_once('_')
            .map(|pair| pair.1)
            .filter(|s| matches!(*s, "vpn" | "standalone"))
    }
    a.split('_').next() == b.split('_').next() && owner(a) == owner(b)
}
