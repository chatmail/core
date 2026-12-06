//! De-HTML.
//!
//! A module to remove HTML tags from the email text

use std::io::BufRead;

use quick_xml::{
    Reader, XmlVersion,
    errors::Error as QuickXmlError,
    events::{BytesStart, BytesText},
};

use crate::simplify::{SimplifiedText, simplify_quote};

#[derive(Default)]
struct Dehtml {
    strbuilder: String,
    quote: String,
    add_text: AddText,
    last_href: Option<String>,
    /// GMX wraps a quote in `<div name="quote">`. After a `<div name="quote">`, this count is
    /// increased at each `<div>` and decreased at each `</div>`. This way we know when the quote ends.
    /// If this is > `0`, then we are inside a `<div name="quote">`
    divs_since_quote_div: u32,
    /// Everything between `<div name="quote">` and `<div name="quoted-content">` is usually metadata
    /// If this is > `0`, then we are inside a `<div name="quoted-content">`.
    divs_since_quoted_content_div: u32,
    /// All-Inkl just puts the quote into `<blockquote> </blockquote>`. This count is
    /// increased at each `<blockquote>` and decreased at each `</blockquote>`.
    blockquotes_since_blockquote: u32,
}

impl Dehtml {
    /// Returns true if HTML parser is currently inside the quote.
    fn is_quote(&self) -> bool {
        self.divs_since_quoted_content_div > 0 || self.blockquotes_since_blockquote > 0
    }

    /// Returns the buffer where the text should be written.
    ///
    /// If the parser is inside the quote, returns the quote buffer.
    fn get_buf(&mut self) -> &mut String {
        if self.is_quote() {
            &mut self.quote
        } else {
            &mut self.strbuilder
        }
    }

    fn get_add_text(&self) -> AddText {
        // Everything between `<div name="quoted">` and `<div name="quoted_content">` is
        // metadata which we don't want.
        if self.divs_since_quote_div > 0 && self.divs_since_quoted_content_div == 0 {
            AddText::No
        } else {
            self.add_text
        }
    }
}

#[derive(Debug, Default, PartialEq, Clone, Copy)]
enum AddText {
    /// Inside `<script>`, `<style>` and similar tags
    /// which contents should not be displayed.
    No,

    #[default]
    YesRemoveLineEnds,

    /// Inside `<pre>`.
    YesPreserveLineEnds,
}

pub(crate) fn dehtml(buf: &str) -> Option<SimplifiedText> {
    let (s, quote) = dehtml_quick_xml(buf);
    if !s.trim().is_empty() {
        let text = dehtml_cleanup(s);
        let top_quote = if !quote.trim().is_empty() {
            Some(dehtml_cleanup(simplify_quote(&quote).0))
        } else {
            None
        };
        return Some(SimplifiedText {
            text,
            top_quote,
            ..Default::default()
        });
    }
    let s = dehtml_manually(buf);
    if !s.trim().is_empty() {
        let text = dehtml_cleanup(s);
        return Some(SimplifiedText {
            text,
            ..Default::default()
        });
    }
    None
}

fn dehtml_cleanup(mut text: String) -> String {
    if text.contains('\r') {
        text.retain(|c| c != '\r');
    }
    let lines = text.trim().split('\n');
    let mut out = String::with_capacity(text.len());
    let mut linebreak = false;
    for line in lines {
        if line.chars().all(char::is_whitespace) {
            linebreak = true;
        } else {
            if !out.is_empty() {
                out.push('\n');
                if linebreak {
                    out.push('\n');
                }
            }
            out.push_str(line.trim_end());
            linebreak = false;
        }
    }
    out
}

fn dehtml_quick_xml(buf: &str) -> (String, String) {
    let buf = buf.trim().trim_start_matches("<!doctype html>");

    let mut dehtml = Dehtml {
        strbuilder: String::with_capacity(buf.len()),
        ..Default::default()
    };

    let mut reader = quick_xml::Reader::from_str(buf);
    reader.config_mut().check_end_names = false;

    let mut char_buf = String::with_capacity(4);

    loop {
        let prev_pos = reader.buffer_position() as usize;
        // Zero-copy `read_event()` slices directly into `buf` without copying every tag/text.
        match reader.read_event() {
            Ok(quick_xml::events::Event::Start(ref e)) => {
                dehtml_starttag_cb(e, &mut dehtml, &reader)
            }
            Ok(quick_xml::events::Event::End(ref e)) => {
                dehtml_endtag_name_cb(e.name().as_ref(), &mut dehtml)
            }
            Ok(quick_xml::events::Event::Text(ref e)) => dehtml_text_cb(e, &mut dehtml),
            Ok(quick_xml::events::Event::CData(ref e)) => {
                str_cb(&String::from_utf8_lossy(e.as_ref()), &mut dehtml)
            }
            Ok(quick_xml::events::Event::Empty(ref e)) => {
                // Handle empty tags as a start tag immediately followed by end tag.
                // For example, `<p/>` is treated as `<p></p>`.
                dehtml_starttag_cb(e, &mut dehtml, &reader);
                dehtml_endtag_name_cb(e.name().as_ref(), &mut dehtml);
            }
            Ok(quick_xml::events::Event::GeneralRef(ref e)) => match e.resolve_char_ref() {
                Err(err) => eprintln!(
                    "resolve_char_ref() error at position {}: {:?}",
                    reader.buffer_position(),
                    err,
                ),
                Ok(Some(ch)) => {
                    char_buf.clear();
                    char_buf.push(ch);
                    str_cb(&char_buf, &mut dehtml);
                }
                Ok(None) => {
                    let event_str = String::from_utf8_lossy(e);
                    if let Some(s) = quick_xml::escape::resolve_html5_entity(&event_str) {
                        str_cb(s, &mut dehtml);
                    } else {
                        // Nonstandard entity. Add escaped.
                        str_cb(&format!("&{event_str};"), &mut dehtml);
                    }
                }
            },
            Err(QuickXmlError::IllFormed(_)) => {
                // This is probably not HTML at all (e.g., an unescaped `&` in a URL or prose)
                // and should be left as is.
                let cur_pos = reader.buffer_position() as usize;
                if let Some(raw) = buf.get(prev_pos..cur_pos) {
                    str_cb(raw, &mut dehtml);
                }
            }
            Err(e) => {
                eprintln!(
                    "Parse html error: Error at position {}: {:?}",
                    reader.buffer_position(),
                    e
                );
            }
            Ok(quick_xml::events::Event::Eof) => break,
            _ => (),
        }
    }

    (dehtml.strbuilder, dehtml.quote)
}

fn dehtml_text_cb(event: &BytesText, dehtml: &mut Dehtml) {
    if dehtml.get_add_text() == AddText::YesPreserveLineEnds
        || dehtml.get_add_text() == AddText::YesRemoveLineEnds
    {
        let event = event as &[_];
        let event_str = std::str::from_utf8(event).unwrap_or_default();
        str_cb(event_str, dehtml);
    }
}

/// Collapses runs of `\r?\n` into a single `replacement` char and appends to `out` with zero regex overhead.
fn push_collapsed_line_ends(out: &mut String, s: &str, replacement: char) {
    if !s.contains('\n') {
        out.push_str(s);
        return;
    }
    let bytes = s.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    let mut chunk_start = 0;
    while i < len {
        let is_lf = bytes.get(i) == Some(&b'\n');
        let is_crlf =
            bytes.get(i) == Some(&b'\r') && bytes.get(i.saturating_add(1)) == Some(&b'\n');
        if is_lf || is_crlf {
            if let Some(chunk) = s.get(chunk_start..i) {
                out.push_str(chunk);
            }
            out.push(replacement);
            // Skip entire run of `(\r?\n)+`.
            while i < len {
                if bytes.get(i) == Some(&b'\n') {
                    i = i.saturating_add(1);
                } else if bytes.get(i) == Some(&b'\r')
                    && bytes.get(i.saturating_add(1)) == Some(&b'\n')
                {
                    i = i.saturating_add(2);
                } else {
                    break;
                }
            }
            chunk_start = i;
        } else {
            i = i.saturating_add(1);
        }
    }
    if let Some(tail) = s.get(chunk_start..) {
        out.push_str(tail);
    }
}

fn str_cb(event_str: &str, dehtml: &mut Dehtml) {
    let add_text = dehtml.get_add_text();
    if add_text == AddText::YesRemoveLineEnds {
        let buf = dehtml.get_buf();
        if !event_str.contains('\n') {
            if !buf.ends_with(' ') && !buf.ends_with('\n') && event_str.starts_with(' ') {
                buf.push(' ');
            }
            buf.push_str(event_str.trim_start());
            return;
        }
        // Check if replacing leading `(\r?\n)+` with ' ' would make the string start with ' '.
        let bytes = event_str.as_bytes();
        let starts_with_space_or_nl = event_str.starts_with(' ')
            || bytes.first() == Some(&b'\n')
            || (bytes.first() == Some(&b'\r') && bytes.get(1) == Some(&b'\n'));
        if !buf.ends_with(' ') && !buf.ends_with('\n') && starts_with_space_or_nl {
            buf.push(' ');
        }
        let trimmed = event_str.trim_start();
        push_collapsed_line_ends(buf, trimmed, ' ');
    } else if add_text == AddText::YesPreserveLineEnds {
        let buf = dehtml.get_buf();
        push_collapsed_line_ends(buf, event_str, '\n');
    }
}

/// Zero-allocation ASCII case-insensitive tag identifier.
fn match_ascii_tag(raw: &[u8]) -> Option<&'static str> {
    let trimmed = raw.trim_ascii();
    if trimmed.eq_ignore_ascii_case(b"p") {
        Some("p")
    } else if trimmed.eq_ignore_ascii_case(b"div") {
        Some("div")
    } else if trimmed.eq_ignore_ascii_case(b"br") {
        Some("br")
    } else if trimmed.eq_ignore_ascii_case(b"a") {
        Some("a")
    } else if trimmed.eq_ignore_ascii_case(b"b") {
        Some("b")
    } else if trimmed.eq_ignore_ascii_case(b"i") {
        Some("i")
    } else if trimmed.eq_ignore_ascii_case(b"em") {
        Some("em")
    } else if trimmed.eq_ignore_ascii_case(b"td") {
        Some("td")
    } else if trimmed.eq_ignore_ascii_case(b"pre") {
        Some("pre")
    } else if trimmed.eq_ignore_ascii_case(b"table") {
        Some("table")
    } else if trimmed.eq_ignore_ascii_case(b"style") {
        Some("style")
    } else if trimmed.eq_ignore_ascii_case(b"script") {
        Some("script")
    } else if trimmed.eq_ignore_ascii_case(b"title") {
        Some("title")
    } else if trimmed.eq_ignore_ascii_case(b"strong") {
        Some("strong")
    } else if trimmed.eq_ignore_ascii_case(b"blockquote") {
        Some("blockquote")
    } else {
        None
    }
}

#[expect(clippy::arithmetic_side_effects)]
fn dehtml_endtag_name_cb(raw_name: &[u8], dehtml: &mut Dehtml) {
    let Some(tag) = match_ascii_tag(raw_name) else {
        return;
    };

    match tag {
        "style" | "script" | "title" | "pre" => {
            *dehtml.get_buf() += "\n\n";
            dehtml.add_text = AddText::YesRemoveLineEnds;
        }
        "div" => {
            pop_tag(&mut dehtml.divs_since_quote_div);
            pop_tag(&mut dehtml.divs_since_quoted_content_div);

            *dehtml.get_buf() += "\n\n";
            dehtml.add_text = AddText::YesRemoveLineEnds;
        }
        "a" => {
            if let Some(ref last_href) = dehtml.last_href.take() {
                let buf = dehtml.get_buf();
                if buf.ends_with('[') {
                    buf.truncate(buf.len() - 1);
                } else {
                    *buf += "](";
                    *buf += last_href;
                    *buf += ")";
                }
            }
        }
        "b" | "strong" if dehtml.get_add_text() != AddText::No => {
            *dehtml.get_buf() += "*";
        }
        "i" | "em" if dehtml.get_add_text() != AddText::No => {
            *dehtml.get_buf() += "_";
        }
        "blockquote" => pop_tag(&mut dehtml.blockquotes_since_blockquote),
        _ => {}
    }
}

#[expect(clippy::arithmetic_side_effects)]
fn dehtml_starttag_cb<B: std::io::BufRead>(
    event: &BytesStart,
    dehtml: &mut Dehtml,
    reader: &quick_xml::Reader<B>,
) {
    let Some(tag) = match_ascii_tag(event.name().as_ref()) else {
        return;
    };

    match tag {
        "p" | "table" | "td" => {
            if !dehtml.strbuilder.is_empty() {
                *dehtml.get_buf() += "\n\n";
            }
            dehtml.add_text = AddText::YesRemoveLineEnds;
        }
        "div" => {
            let need_quote = dehtml.divs_since_quote_div == 0;
            let need_quoted_content = dehtml.divs_since_quoted_content_div == 0;
            if !need_quote {
                dehtml.divs_since_quote_div += 1;
            }
            if !need_quoted_content {
                dehtml.divs_since_quoted_content_div += 1;
            }
            if need_quote || need_quoted_content {
                let (has_quote, has_quoted_content) =
                    div_contains_quote_attrs(event, reader, need_quote, need_quoted_content);
                if need_quote && has_quote {
                    dehtml.divs_since_quote_div += 1;
                }
                if need_quoted_content && has_quoted_content {
                    dehtml.divs_since_quoted_content_div += 1;
                }
            }

            *dehtml.get_buf() += "\n\n";
            dehtml.add_text = AddText::YesRemoveLineEnds;
        }
        "br" => {
            *dehtml.get_buf() += "\n";
            dehtml.add_text = AddText::YesRemoveLineEnds;
        }
        "style" | "script" | "title" => {
            dehtml.add_text = AddText::No;
        }
        "pre" => {
            *dehtml.get_buf() += "\n\n";
            dehtml.add_text = AddText::YesPreserveLineEnds;
        }
        "a" => {
            if let Some(href) = event
                .html_attributes()
                .filter_map(|attr| attr.ok())
                .find(|attr| attr.key.as_ref().trim_ascii().eq_ignore_ascii_case(b"href"))
            {
                let href = href
                    .decoded_and_normalized_value(XmlVersion::Implicit1_0, reader.decoder())
                    .unwrap_or_default()
                    .into_owned();

                if !href.is_empty() {
                    dehtml.last_href = Some(href);
                    *dehtml.get_buf() += "[";
                }
            }
        }
        "b" | "strong" if dehtml.get_add_text() != AddText::No => {
            *dehtml.get_buf() += "*";
        }
        "i" | "em" if dehtml.get_add_text() != AddText::No => {
            *dehtml.get_buf() += "_";
        }
        "blockquote" => dehtml.blockquotes_since_blockquote += 1,
        _ => {}
    }
}

/// In order to know when a specific tag is closed, we need to count the opening and closing tags.
/// The `counts`s are stored in the `Dehtml` struct.
#[expect(clippy::arithmetic_side_effects)]
fn pop_tag(count: &mut u32) {
    if *count > 0 {
        *count -= 1;
    }
}

/// Checks whether a `<div>` tag contains attributes equal to `"quote"` and/or `"quoted-content"`
/// in a single attribute pass, avoiding entity decoding on attributes that cannot match.
fn div_contains_quote_attrs(
    event: &BytesStart,
    reader: &Reader<impl BufRead>,
    need_quote: bool,
    need_quoted_content: bool,
) -> (bool, bool) {
    let mut has_quote = false;
    let mut has_quoted_content = false;
    for attr in event.attributes().flatten() {
        let raw = attr.value.as_ref();
        if !raw.contains(&b'&') && !raw.contains(&b'\r') && !raw.contains(&b'\n') && !raw.contains(&b'\t') {
            if need_quote && !has_quote && raw == b"quote" {
                has_quote = true;
            }
            if need_quoted_content && !has_quoted_content && raw == b"quoted-content" {
                has_quoted_content = true;
            }
        } else if let Ok(v) =
            attr.decoded_and_normalized_value(XmlVersion::Implicit1_0, reader.decoder())
        {
            if need_quote && !has_quote && v == "quote" {
                has_quote = true;
            }
            if need_quoted_content && !has_quoted_content && v == "quoted-content" {
                has_quoted_content = true;
            }
        }
        if (!need_quote || has_quote) && (!need_quoted_content || has_quoted_content) {
            break;
        }
    }
    (has_quote, has_quoted_content)
}

pub fn dehtml_manually(buf: &str) -> String {
    // Just strip out everything between "<" and ">"
    let mut strbuilder = String::new();
    let mut show_next_chars = true;
    for c in buf.chars() {
        match c {
            '<' => show_next_chars = false,
            '>' => show_next_chars = true,
            _ => {
                if show_next_chars {
                    strbuilder.push(c)
                }
            }
        }
    }
    strbuilder
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dehtml() {
        let cases = vec![
            (
                "<a href='https://example.com'> Foo </a>",
                "[ Foo ](https://example.com)",
            ),
            ("<b> bar </b>", "* bar *"),
            ("<i>foo</i>", "_foo_"),
            ("<b> bar <i> foo", "* bar _ foo"),
            ("&amp; bar", "& bar"),
            // Despite missing ', this should be shown:
            ("<a href='/foo.png>Hi</a> ", "Hi"),
            ("No link: <a href='https://get.delta.chat/'/>", "No link:"),
            (
                "No link: <a href='https://get.delta.chat/'></a>",
                "No link:",
            ),
            ("<!doctype html>\n<b>fat text</b>", "*fat text*"),
            // Invalid html (at least DC should show the text if the html is invalid):
            ("<!some invalid html code>\n<b>some text</b>", "some text"),
        ];
        for (input, output) in cases {
            assert_eq!(dehtml(input).unwrap().text, output);
        }
        let none_cases = vec!["<html> </html>", ""];
        for input in none_cases {
            assert_eq!(dehtml(input), None);
        }
    }

    #[test]
    fn test_dehtml_parse_br() {
        let html = "line1<br>line2";
        let plain = dehtml(html).unwrap().text;
        assert_eq!(plain, "line1\nline2");

        let html = "line1<br> line2";
        let plain = dehtml(html).unwrap().text;
        assert_eq!(plain, "line1\nline2");

        let html = "line1  <br><br> line2";
        let plain = dehtml(html).unwrap().text;
        assert_eq!(plain, "line1\n\nline2");

        let html = "\r\r\nline1<br>\r\n\r\n\r\rline2<br/>line3\n\r";
        let plain = dehtml(html).unwrap().text;
        assert_eq!(plain, "line1\nline2\nline3");
    }

    #[test]
    fn test_dehtml_parse_span() {
        assert_eq!(dehtml("<span>Foo</span>bar").unwrap().text, "Foobar");
        assert_eq!(dehtml("<span>Foo</span> bar").unwrap().text, "Foo bar");
        assert_eq!(dehtml("<span>Foo </span>bar").unwrap().text, "Foo bar");
        assert_eq!(dehtml("<span>Foo</span>\nbar").unwrap().text, "Foo bar");
        assert_eq!(dehtml("\n<span>Foo</span> bar").unwrap().text, "Foo bar");
        assert_eq!(dehtml("<span>Foo</span>\n\nbar").unwrap().text, "Foo bar");
        assert_eq!(dehtml("Foo\n<span>bar</span>").unwrap().text, "Foo bar");
        assert_eq!(dehtml("Foo<span>\nbar</span>").unwrap().text, "Foo bar");
    }

    #[test]
    fn test_dehtml_parse_p() {
        let html = "<p>Foo</p><p>Bar</p>";
        let plain = dehtml(html).unwrap().text;
        assert_eq!(plain, "Foo\n\nBar");

        let html = "<p>Foo<p>Bar";
        let plain = dehtml(html).unwrap().text;
        assert_eq!(plain, "Foo\n\nBar");

        let html = "<p>Foo</p><p>Bar<p>Baz";
        let plain = dehtml(html).unwrap().text;
        assert_eq!(plain, "Foo\n\nBar\n\nBaz");
    }

    #[test]
    fn test_dehtml_parse_href() {
        let html = "<a href=url>text</a>";
        let plain = dehtml(html).unwrap().text;

        assert_eq!(plain, "[text](url)");
    }

    #[test]
    fn test_dehtml_case_sensitive_link() {
        let html = "<html><A HrEf=\"https://foo.bar/Data\">case in URLs matter</A></html>";
        let plain = dehtml(html).unwrap().text;
        assert_eq!(plain, "[case in URLs matter](https://foo.bar/Data)");
    }

    #[test]
    fn test_dehtml_bold_text() {
        let html = "<!DOCTYPE name [<!DOCTYPE ...>]><!-- comment -->text <b><?php echo ... ?>bold</b><![CDATA[<>]]>";
        let plain = dehtml(html).unwrap().text;

        assert_eq!(plain, "text *bold*<>");
    }

    #[test]
    fn test_dehtml_html_encoded() {
        let html = "&lt;&gt;&quot;&apos;&amp; &auml;&Auml;&ouml;&Ouml;&uuml;&Uuml;&szlig; foo&AElig;&ccedil;&Ccedil; &diams;&lrm;&rlm;&zwnj;&noent;&zwj;";

        let plain = dehtml(html).unwrap().text;

        assert_eq!(
            plain,
            "<>\"\'& äÄöÖüÜß fooÆçÇ \u{2666}\u{200e}\u{200f}\u{200c}&noent;\u{200d}"
        );
    }

    #[test]
    fn test_unclosed_tags() {
        let input = r##"
        <!DOCTYPE HTML PUBLIC '-//W3C//DTD HTML 4.01 Transitional//EN'
        'http://www.w3.org/TR/html4/loose.dtd'>
        <html>
        <head>
        <title>Hi</title>
        <meta http-equiv='Content-Type' content='text/html; charset=iso-8859-1'>						
        </head>
        <body>
        lots of text
        </body>
        </html>
        "##;
        let txt = dehtml(input).unwrap();
        assert_eq!(txt.text.trim(), "lots of text");
    }

    #[test]
    fn test_pre_tag() {
        let input = "<html><pre>\ntwo\nlines\n</pre></html>";
        let txt = dehtml(input).unwrap();
        assert_eq!(txt.text.trim(), "two\nlines");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_quote_div() {
        let input = include_str!("../test-data/message/gmx-quote-body.eml");
        let dehtml = dehtml(input).unwrap();
        let SimplifiedText {
            text,
            is_forwarded,
            is_cut,
            top_quote,
            footer,
        } = dehtml;
        assert_eq!(text, "Test");
        assert_eq!(is_forwarded, false);
        assert_eq!(is_cut, false);
        assert_eq!(top_quote.as_deref(), Some("test"));
        assert_eq!(footer, None);
    }

    #[test]
    fn test_spaces() {
        let input = include_str!("../test-data/spaces.html");
        let txt = dehtml(input).unwrap();
        assert_eq!(
            txt.text,
            "Welcome back to Strolling!\n\nHey there,\n\nWelcome back! Use this link to securely sign in to your Strolling account:\n\nSign in to Strolling\n\nFor your security, the link will expire in 24 hours time.\n\nSee you soon!\n\nYou can also copy & paste this URL into your browser:\n\nhttps://strolling.rosano.ca/members/?token=XXX&action=signin&r=https%3A%2F%2Fstrolling.rosano.ca%2F\n\nIf you did not make this request, you can safely ignore this email.\n\nThis message was sent from [strolling.rosano.ca](https://strolling.rosano.ca/) to [alice@example.org](mailto:alice@example.org)"
        );
    }
}
