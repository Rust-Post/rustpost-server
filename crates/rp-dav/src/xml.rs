//! The XML that WebDAV request bodies need: elements, attributes, text,
//! CDATA, comments and namespaces. No DTDs (a DOCTYPE is refused, so there
//! is no entity expansion), bounded depth. And a few writing helpers.

use std::collections::HashMap;

pub const DAV: &str = "DAV:";
pub const CALDAV: &str = "urn:ietf:params:xml:ns:caldav";
pub const CARDDAV: &str = "urn:ietf:params:xml:ns:carddav";
pub const CS: &str = "http://calendarserver.org/ns/";
pub const APPLE: &str = "http://apple.com/ns/ical/";

const MAX_DEPTH: usize = 64;

/// A parsed element with its namespace resolved.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Element {
    pub ns: String,
    pub name: String,
    /// `(namespace, local name, value)`; unprefixed attributes have no
    /// namespace.
    pub attrs: Vec<(String, String, String)>,
    pub children: Vec<Element>,
    pub text: String,
}

impl Element {
    pub fn is(&self, ns: &str, name: &str) -> bool {
        self.ns == ns && self.name == name
    }

    pub fn child(&self, ns: &str, name: &str) -> Option<&Element> {
        self.children.iter().find(|c| c.is(ns, name))
    }

    pub fn children_named<'a>(
        &'a self,
        ns: &'a str,
        name: &'a str,
    ) -> impl Iterator<Item = &'a Element> + 'a {
        self.children.iter().filter(move |c| c.is(ns, name))
    }

    /// An attribute without namespace.
    pub fn attr(&self, name: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|(ns, local, _)| ns.is_empty() && local == name)
            .map(|(_, _, v)| v.as_str())
    }

    pub fn text(&self) -> &str {
        self.text.trim()
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct XmlError(pub &'static str);

struct Parser<'a> {
    input: &'a str,
    at: usize,
}

impl<'a> Parser<'a> {
    fn rest(&self) -> &'a str {
        &self.input[self.at..]
    }

    fn eat(&mut self, prefix: &str) -> bool {
        if self.rest().starts_with(prefix) {
            self.at += prefix.len();
            true
        } else {
            false
        }
    }

    fn skip_until(&mut self, end: &str) -> Result<&'a str, XmlError> {
        let rest = self.rest();
        let found = rest.find(end).ok_or(XmlError("unterminated construct"))?;
        self.at += found + end.len();
        Ok(&rest[..found])
    }

    fn skip_space(&mut self) {
        let trimmed = self.rest().trim_start();
        self.at = self.input.len() - trimmed.len();
    }

    /// Whitespace, comments and processing instructions.
    fn skip_misc(&mut self) -> Result<(), XmlError> {
        loop {
            self.skip_space();
            if self.eat("<!--") {
                self.skip_until("-->")?;
            } else if self.rest().starts_with("<?") {
                self.skip_until("?>")?;
            } else if self.rest().starts_with("<!") && !self.rest().starts_with("<![CDATA[") {
                return Err(XmlError("DTDs are not accepted"));
            } else {
                return Ok(());
            }
        }
    }

    fn name(&mut self) -> Result<&'a str, XmlError> {
        let rest = self.rest();
        let end = rest
            .find(|c: char| c.is_whitespace() || matches!(c, '/' | '>' | '=' | '<'))
            .unwrap_or(rest.len());
        if end == 0 {
            return Err(XmlError("expected a name"));
        }
        self.at += end;
        Ok(&rest[..end])
    }
}

/// Decodes the five entities and character references.
fn unescape(text: &str) -> Result<String, XmlError> {
    if !text.contains('&') {
        return Ok(text.to_owned());
    }
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        let semi = after.find(';').ok_or(XmlError("bad entity"))?;
        let entity = &after[..semi];
        let c = match entity {
            "lt" => '<',
            "gt" => '>',
            "amp" => '&',
            "quot" => '"',
            "apos" => '\'',
            _ => {
                let code = if let Some(hex) = entity
                    .strip_prefix("#x")
                    .or_else(|| entity.strip_prefix("#X"))
                {
                    u32::from_str_radix(hex, 16).ok()
                } else if let Some(dec) = entity.strip_prefix('#') {
                    dec.parse().ok()
                } else {
                    None
                };
                code.and_then(char::from_u32)
                    .ok_or(XmlError("bad entity"))?
            }
        };
        out.push(c);
        rest = &after[semi + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

struct Raw<'a> {
    qname: &'a str,
    attrs: Vec<(&'a str, String)>,
}

/// Parses a document and returns its root element.
pub fn parse(input: &str) -> Result<Element, XmlError> {
    let input = input.strip_prefix('\u{feff}').unwrap_or(input);
    let mut p = Parser { input, at: 0 };
    p.skip_misc()?;
    let mut scopes: Vec<HashMap<String, String>> = vec![HashMap::from([(
        "xml".to_owned(),
        "http://www.w3.org/XML/1998/namespace".to_owned(),
    )])];
    let mut stack: Vec<(Element, String)> = Vec::new();
    let mut root: Option<Element> = None;
    loop {
        if root.is_some() {
            p.skip_misc()?;
            if p.at < input.len() {
                return Err(XmlError("content after the root element"));
            }
            break;
        }
        if p.at >= input.len() {
            return Err(XmlError("unexpected end"));
        }
        if p.eat("<!--") {
            p.skip_until("-->")?;
        } else if p.rest().starts_with("<?") {
            p.skip_until("?>")?;
        } else if p.eat("<![CDATA[") {
            let data = p.skip_until("]]>")?;
            match stack.last_mut() {
                Some((element, _)) => element.text.push_str(data),
                None => return Err(XmlError("text outside the root")),
            }
        } else if p.rest().starts_with("<!") {
            return Err(XmlError("DTDs are not accepted"));
        } else if p.eat("</") {
            let qname = p.name()?;
            p.skip_space();
            if !p.eat(">") {
                return Err(XmlError("bad end tag"));
            }
            let (element, open) = stack.pop().ok_or(XmlError("end tag without start"))?;
            if open != qname {
                return Err(XmlError("mismatched end tag"));
            }
            scopes.pop();
            match stack.last_mut() {
                Some((parent, _)) => parent.children.push(element),
                None => root = Some(element),
            }
        } else if p.eat("<") {
            let qname = p.name()?;
            let mut raw = Raw {
                qname,
                attrs: Vec::new(),
            };
            let closed;
            loop {
                p.skip_space();
                if p.eat("/>") {
                    closed = true;
                    break;
                }
                if p.eat(">") {
                    closed = false;
                    break;
                }
                let name = p.name()?;
                p.skip_space();
                if !p.eat("=") {
                    return Err(XmlError("attribute without value"));
                }
                p.skip_space();
                let quote = if p.eat("\"") {
                    "\""
                } else if p.eat("'") {
                    "'"
                } else {
                    return Err(XmlError("unquoted attribute"));
                };
                let value = unescape(p.skip_until(quote)?)?;
                raw.attrs.push((name, value));
            }
            if stack.len() >= MAX_DEPTH {
                return Err(XmlError("nested too deep"));
            }
            let mut scope = scopes.last().cloned().unwrap_or_default();
            for (name, value) in &raw.attrs {
                if *name == "xmlns" {
                    scope.insert(String::new(), value.clone());
                } else if let Some(prefix) = name.strip_prefix("xmlns:") {
                    scope.insert(prefix.to_owned(), value.clone());
                }
            }
            let resolve = |qname: &str, is_attr: bool| -> Result<(String, String), XmlError> {
                match qname.split_once(':') {
                    Some((prefix, local)) => scope
                        .get(prefix)
                        .map(|ns| (ns.clone(), local.to_owned()))
                        .ok_or(XmlError("unbound namespace prefix")),
                    None if is_attr => Ok((String::new(), qname.to_owned())),
                    None => Ok((scope.get("").cloned().unwrap_or_default(), qname.to_owned())),
                }
            };
            let (ns, name) = resolve(raw.qname, false)?;
            let mut attrs = Vec::new();
            for (qname, value) in raw.attrs {
                if qname == "xmlns" || qname.starts_with("xmlns:") {
                    continue;
                }
                let (ans, local) = resolve(qname, true)?;
                attrs.push((ans, local, value));
            }
            let element = Element {
                ns,
                name,
                attrs,
                children: Vec::new(),
                text: String::new(),
            };
            if closed {
                match stack.last_mut() {
                    Some((parent, _)) => parent.children.push(element),
                    None => root = Some(element),
                }
            } else {
                scopes.push(scope);
                stack.push((element, raw.qname.to_owned()));
            }
        } else {
            let rest = p.rest();
            let end = rest.find('<').unwrap_or(rest.len());
            let text = unescape(&rest[..end])?;
            p.at += end;
            match stack.last_mut() {
                Some((element, _)) => element.text.push_str(&text),
                None if text.trim().is_empty() => {}
                None => return Err(XmlError("text outside the root")),
            }
        }
    }
    root.ok_or(XmlError("no root element"))
}

/// Escapes element text. A CR is written as a reference so CRLF line
/// ends of calendar data survive XML's line-end normalisation.
pub fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '&' => out.push_str("&amp;"),
            '\r' => out.push_str("&#13;"),
            c => out.push(c),
        }
    }
    out
}

/// Escapes a double-quoted attribute value.
pub fn escape_attr(text: &str) -> String {
    escape(text).replace('"', "&quot;")
}

/// The prefix we write for a namespace, if it is one of ours.
pub fn prefix(ns: &str) -> Option<&'static str> {
    match ns {
        DAV => Some("D"),
        CALDAV => Some("C"),
        CARDDAV => Some("R"),
        CS => Some("CS"),
        APPLE => Some("A"),
        _ => None,
    }
}

/// The declarations of our prefixes, for a root element.
pub const NAMESPACES: &str = "xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\" \
    xmlns:CS=\"http://calendarserver.org/ns/\" xmlns:A=\"http://apple.com/ns/ical/\" \
    xmlns:R=\"urn:ietf:params:xml:ns:carddav\"";

/// An element with the given inner XML; a namespace we have no prefix for
/// is declared on the element itself.
pub fn element(ns: &str, name: &str, inner: &str) -> String {
    let (open, close) = match prefix(ns) {
        Some(p) => (format!("{p}:{name}"), format!("{p}:{name}")),
        None if ns.is_empty() => (name.to_owned(), name.to_owned()),
        None => (
            format!("X:{name} xmlns:X=\"{}\"", escape_attr(ns)),
            format!("X:{name}"),
        ),
    };
    if inner.is_empty() {
        format!("<{open}/>")
    } else {
        format!("<{open}>{inner}</{close}>")
    }
}

/// `<D:href>…</D:href>`.
pub fn href(path: &str) -> String {
    format!("<D:href>{}</D:href>", escape(path))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_namespaces_text_and_attributes() {
        let doc = r#"<?xml version="1.0" encoding="utf-8" ?>
<!-- a comment -->
<D:propfind xmlns:D="DAV:" xmlns="urn:ietf:params:xml:ns:caldav">
  <D:prop>
    <D:displayname/>
    <calendar-description/>
    <x:color xmlns:x="http://apple.com/ns/ical/">#FF0000</x:color>
    <D:href>/dav/a%20b/&amp;&#x41;&#66;<![CDATA[<raw>]]></D:href>
    <comp name='VEVENT' D:extra="1"/>
  </D:prop>
</D:propfind>"#;
        let root = parse(doc).unwrap();
        assert!(root.is(DAV, "propfind"));
        let prop = root.child(DAV, "prop").unwrap();
        let names: Vec<(&str, &str)> = prop
            .children
            .iter()
            .map(|c| (c.ns.as_str(), c.name.as_str()))
            .collect();
        assert_eq!(
            names,
            [
                (DAV, "displayname"),
                (CALDAV, "calendar-description"),
                (APPLE, "color"),
                (DAV, "href"),
                (CALDAV, "comp")
            ]
        );
        assert_eq!(prop.child(APPLE, "color").unwrap().text(), "#FF0000");
        assert_eq!(
            prop.child(DAV, "href").unwrap().text(),
            "/dav/a%20b/&AB<raw>"
        );
        let comp = prop.child(CALDAV, "comp").unwrap();
        assert_eq!(comp.attr("name"), Some("VEVENT"));
        assert_eq!(
            comp.attrs[1],
            (DAV.to_owned(), "extra".to_owned(), "1".to_owned())
        );
    }

    #[test]
    fn refuses_what_it_should() {
        for bad in [
            "",
            "<a>",
            "<a></b>",
            "<x:a/>",
            "<!DOCTYPE a [<!ENTITY e \"x\">]><a>&e;</a>",
            "<a/><b/>",
            "<a b=c/>",
            "<a>&bogus;</a>",
            "text<a/>",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
        let deep = "<a>".repeat(100) + &"</a>".repeat(100);
        assert!(parse(&deep).is_err());
    }

    #[test]
    fn writes_elements_in_any_namespace() {
        assert_eq!(
            element(DAV, "displayname", "x &amp; y"),
            "<D:displayname>x &amp; y</D:displayname>"
        );
        assert_eq!(
            element("http://example.com/ns", "thing", ""),
            "<X:thing xmlns:X=\"http://example.com/ns\"/>"
        );
        assert_eq!(
            escape("<a href=\"x\">&</a>"),
            "&lt;a href=\"x\"&gt;&amp;&lt;/a&gt;"
        );
        assert_eq!(escape_attr("a\"b"), "a&quot;b");
    }
}
