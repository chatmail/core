//! Handle plain text together with some attributes.

use std::borrow::Cow;

use regex::regex;

use crate::simplify::remove_message_footer;

/// HTML-escapes the minimal set of characters (`"`, `&`, `'`, `<`, `>`),
/// matching `escaper::encode_minimal` without per-character binary search or unnecessary allocations.
pub(crate) fn encode_minimal_html(s: &str) -> Cow<'_, str> {
    let bytes = s.as_bytes();
    let Some(first) = bytes
        .iter()
        .position(|&b| matches!(b, b'"' | b'&' | b'\'' | b'<' | b'>'))
    else {
        return Cow::Borrowed(s);
    };

    let mut out = String::with_capacity(s.len().saturating_add(16));
    if let Some(prefix) = s.get(..first) {
        out.push_str(prefix);
    }
    if let Some(rest) = s.get(first..) {
        push_html_escaped(&mut out, rest);
    }
    Cow::Owned(out)
}

/// Appends `s` to `out` with minimal HTML escaping (`"`, `&`, `'`, `<`, `>`).
fn push_html_escaped(out: &mut String, s: &str) {
    let mut last = 0;
    for (i, b) in s.bytes().enumerate() {
        let entity = match b {
            b'"' => "&quot;",
            b'&' => "&amp;",
            b'\'' => "&#x27;",
            b'<' => "&lt;",
            b'>' => "&gt;",
            _ => continue,
        };
        if let Some(chunk) = s.get(last..i) {
            out.push_str(chunk);
        }
        out.push_str(entity);
        last = i.saturating_add(1);
    }
    if let Some(tail) = s.get(last..) {
        out.push_str(tail);
    }
}

/// Plaintext message body together with format=flowed attributes.
#[derive(Debug)]
pub struct PlainText {
    /// The text itself.
    pub text: String,

    /// Text may "flowed" as defined in [RFC 2646](https://tools.ietf.org/html/rfc2646).
    /// At a glance, that means, if a line ends with a space, it is merged with the next one
    /// and the first leading spaces is ignored
    /// (to allow lines starting with `>` that normally indicates a quote)
    pub flowed: bool,

    /// If set together with "flowed",
    /// The space indicating merging two lines is removed.
    pub delsp: bool,
}

impl PlainText {
    /// Convert plain text to HTML.
    /// The function handles quotes, links, fixed and floating text paragraphs.
    pub fn to_html(&self) -> String {
        let linkify_mail_re = regex!(r"\b([\w.\-+]+@[\w.\-]+)\b");
        let linkify_url_re = regex!(r"\b((http|https|ftp|ftps):[\w.,:;$/@!?&%\-~=#+]+)");

        let lines: Vec<&str> = self.text.lines().collect();
        let (lines, _footer) = remove_message_footer(&lines);

        const HEADER: &str = r#"<!DOCTYPE html>
<html><head>
<meta http-equiv="Content-Type" content="text/html; charset=utf-8" />
<meta name="color-scheme" content="light dark" />
</head><body dir="auto" style="unicode-bidi: plaintext">
"#;
        const FOOTER: &str = "</body></html>\n";

        let mut ret = String::with_capacity(
            HEADER
                .len()
                .saturating_add(FOOTER.len())
                .saturating_add(self.text.len())
                .saturating_add(lines.len().saturating_mul(6)),
        );
        ret.push_str(HEADER);

        let mut scratch = String::new();
        for raw_line in lines {
            let is_quote = raw_line.starts_with('>');

            // Strip any stray '\r' (only allocate if present; `.lines()` already strips `\r\n`).
            let cleaned: Cow<'_, str> = if raw_line.contains('\r') {
                Cow::Owned(raw_line.replace('\r', ""))
            } else {
                Cow::Borrowed(raw_line)
            };

            // we need to do html-entity-encoding after linkify, as otherwise encapsulated links
            // as <http://example.org> cannot be handled correctly
            // (they would become &lt;http://example.org&gt; where the trailing &gt; would become a valid url part).
            // to avoid double encoding, we escape our html-entities by \r that must not be used in the string elsewhere.
            let mut has_links = false;
            let after_mail: Cow<'_, str> = if cleaned.contains('@') {
                match linkify_mail_re
                    .replace_all(&cleaned, "\rLTa href=\rQUOTmailto:$1\rQUOT\rGT$1\rLT/a\rGT")
                {
                    Cow::Borrowed(_) => cleaned,
                    Cow::Owned(s) => {
                        has_links = true;
                        Cow::Owned(s)
                    }
                }
            } else {
                cleaned
            };

            let after_url: Cow<'_, str> =
                if after_mail.contains("tp:") || after_mail.contains("tps:") {
                match linkify_url_re.replace_all(&after_mail, "\rLTa href=\rQUOT$1\rQUOT\rGT$1\rLT/a\rGT")
                {
                    Cow::Borrowed(_) => after_mail,
                    Cow::Owned(s) => {
                        has_links = true;
                        Cow::Owned(s)
                    }
                }
            } else {
                after_mail
            };

            let escaped_line: &str = if !has_links {
                match encode_minimal_html(&after_url) {
                    Cow::Borrowed(_) => &after_url,
                    Cow::Owned(s) => {
                        scratch = s;
                        &scratch
                    }
                }
            } else {
                scratch.clear();
                push_html_escaped(&mut scratch, &after_url);
                // Restore our escaped HTML tags in a single pass.
                let mut restored = String::with_capacity(scratch.len());
                let mut rest = scratch.as_str();
                while let Some(pos) = rest.find('\r') {
                    if let Some(head) = rest.get(..pos) {
                        restored.push_str(head);
                    }
                    let tail = rest.get(pos.saturating_add(1)..).unwrap_or_default();
                    if let Some(after) = tail.strip_prefix("LT") {
                        restored.push('<');
                        rest = after;
                    } else if let Some(after) = tail.strip_prefix("GT") {
                        restored.push('>');
                        rest = after;
                    } else if let Some(after) = tail.strip_prefix("QUOT") {
                        restored.push('"');
                        rest = after;
                    } else {
                        restored.push('\r');
                        rest = tail;
                    }
                }
                restored.push_str(rest);
                scratch = restored;
                &scratch
            };

            let mut body = if self.flowed {
                // flowed text as of RFC 3676 -
                // a leading space shall be removed
                // and is only there to allow > at the beginning of a line that is no quote.
                escaped_line.strip_prefix(' ').unwrap_or(escaped_line)
            } else {
                escaped_line
            };

            let add_br = if self.flowed {
                if body.ends_with(' ') && !is_quote {
                    if self.delsp {
                        body = body.strip_suffix(' ').unwrap_or(body);
                    }
                    false
                } else {
                    true
                }
            } else {
                true
            };

            if is_quote {
                ret.push_str("<em>");
                ret.push_str(body);
                ret.push_str("</em>");
                if add_br {
                    ret.push_str("<br/>\n");
                }
            } else {
                let len_with_indentation = body.len();
                let trimmed = body.trim_start_matches(' ');
                for _ in trimmed.len()..len_with_indentation {
                    ret.push_str("&nbsp;");
                }
                ret.push_str(trimmed);
                if add_br {
                    ret.push_str("<br/>\n");
                }
            }
        }
        ret.push_str(FOOTER);
        ret
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_plain_to_html() {
        let html = PlainText {
            text: r##"line 1
line 2
line with https://link-mid-of-line.org and http://link-end-of-line.com/file?foo=bar%20
http://link-at-start-of-line.org
"##
            .to_string(),
            flowed: false,
            delsp: false,
        }
        .to_html();
        assert_eq!(
            html,
            r#"<!DOCTYPE html>
<html><head>
<meta http-equiv="Content-Type" content="text/html; charset=utf-8" />
<meta name="color-scheme" content="light dark" />
</head><body dir="auto" style="unicode-bidi: plaintext">
line 1<br/>
line 2<br/>
line with <a href="https://link-mid-of-line.org">https://link-mid-of-line.org</a> and <a href="http://link-end-of-line.com/file?foo=bar%20">http://link-end-of-line.com/file?foo=bar%20</a><br/>
<a href="http://link-at-start-of-line.org">http://link-at-start-of-line.org</a><br/>
</body></html>
"#
        );
    }

    #[test]
    fn test_plain_remove_signature() {
        let html = PlainText {
            text: "Foo\nbar\n-- \nSignature here".to_string(),
            flowed: false,
            delsp: false,
        }
        .to_html();
        assert_eq!(
            html,
            r#"<!DOCTYPE html>
<html><head>
<meta http-equiv="Content-Type" content="text/html; charset=utf-8" />
<meta name="color-scheme" content="light dark" />
</head><body dir="auto" style="unicode-bidi: plaintext">
Foo<br/>
bar<br/>
</body></html>
"#
        );
    }

    #[test]
    fn test_plain_to_html_encapsulated() {
        let html = PlainText {
            text: r#"line with <http://encapsulated.link/?foo=_bar> here!"#.to_string(),
            flowed: false,
            delsp: false,
        }
        .to_html();
        assert_eq!(
            html,
            r#"<!DOCTYPE html>
<html><head>
<meta http-equiv="Content-Type" content="text/html; charset=utf-8" />
<meta name="color-scheme" content="light dark" />
</head><body dir="auto" style="unicode-bidi: plaintext">
line with &lt;<a href="http://encapsulated.link/?foo=_bar">http://encapsulated.link/?foo=_bar</a>&gt; here!<br/>
</body></html>
"#
        );
    }

    #[test]
    fn test_plain_to_html_nolink() {
        let html = PlainText {
            text: r#"line with nohttp://no.link here"#.to_string(),
            flowed: false,
            delsp: false,
        }
        .to_html();
        assert_eq!(
            html,
            r#"<!DOCTYPE html>
<html><head>
<meta http-equiv="Content-Type" content="text/html; charset=utf-8" />
<meta name="color-scheme" content="light dark" />
</head><body dir="auto" style="unicode-bidi: plaintext">
line with nohttp://no.link here<br/>
</body></html>
"#
        );
    }

    #[test]
    fn test_plain_to_html_mailto() {
        let html = PlainText {
            text: r#"just an address: foo@bar.org another@one.de"#.to_string(),
            flowed: false,
            delsp: false,
        }
        .to_html();
        assert_eq!(
            html,
            r#"<!DOCTYPE html>
<html><head>
<meta http-equiv="Content-Type" content="text/html; charset=utf-8" />
<meta name="color-scheme" content="light dark" />
</head><body dir="auto" style="unicode-bidi: plaintext">
just an address: <a href="mailto:foo@bar.org">foo@bar.org</a> <a href="mailto:another@one.de">another@one.de</a><br/>
</body></html>
"#
        );
    }

    #[test]
    fn test_plain_to_html_flowed() {
        let html = PlainText {
            text: "line \nstill line\n>quote \n>still quote\n >no quote".to_string(),
            flowed: true,
            delsp: false,
        }
        .to_html();
        assert_eq!(
            html,
            r#"<!DOCTYPE html>
<html><head>
<meta http-equiv="Content-Type" content="text/html; charset=utf-8" />
<meta name="color-scheme" content="light dark" />
</head><body dir="auto" style="unicode-bidi: plaintext">
line still line<br/>
<em>&gt;quote </em><br/>
<em>&gt;still quote</em><br/>
&gt;no quote<br/>
</body></html>
"#
        );
    }

    #[test]
    fn test_plain_to_html_flowed_delsp() {
        let html = PlainText {
            text: "line \nstill line\n>quote \n>still quote\n >no quote".to_string(),
            flowed: true,
            delsp: true,
        }
        .to_html();
        assert_eq!(
            html,
            r#"<!DOCTYPE html>
<html><head>
<meta http-equiv="Content-Type" content="text/html; charset=utf-8" />
<meta name="color-scheme" content="light dark" />
</head><body dir="auto" style="unicode-bidi: plaintext">
linestill line<br/>
<em>&gt;quote </em><br/>
<em>&gt;still quote</em><br/>
&gt;no quote<br/>
</body></html>
"#
        );
    }

    #[test]
    fn test_plain_to_html_fixed() {
        let html = PlainText {
            text: "line \nstill line\n>quote \n>still quote\n >no quote".to_string(),
            flowed: false,
            delsp: false,
        }
        .to_html();
        assert_eq!(
            html,
            r#"<!DOCTYPE html>
<html><head>
<meta http-equiv="Content-Type" content="text/html; charset=utf-8" />
<meta name="color-scheme" content="light dark" />
</head><body dir="auto" style="unicode-bidi: plaintext">
line <br/>
still line<br/>
<em>&gt;quote </em><br/>
<em>&gt;still quote</em><br/>
&nbsp;&gt;no quote<br/>
</body></html>
"#
        );
    }

    #[test]
    fn test_plain_to_html_indentation() {
        let html = PlainText {
            text: "def foo():\n    pass\n\ndef bar(x):\n    return x + 5".to_string(),
            flowed: false,
            delsp: false,
        }
        .to_html();
        assert_eq!(
            html,
            r#"<!DOCTYPE html>
<html><head>
<meta http-equiv="Content-Type" content="text/html; charset=utf-8" />
<meta name="color-scheme" content="light dark" />
</head><body dir="auto" style="unicode-bidi: plaintext">
def foo():<br/>
&nbsp;&nbsp;&nbsp;&nbsp;pass<br/>
<br/>
def bar(x):<br/>
&nbsp;&nbsp;&nbsp;&nbsp;return x + 5<br/>
</body></html>
"#
        );
    }
}
