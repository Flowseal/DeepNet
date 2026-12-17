use anyhow::{Result, ensure};
use deepnet_core::PacketColor;
use quick_xml::{Reader, events::Event};
use std::{io::BufRead, process::Command};

#[derive(Debug)]
pub struct PacketSummary {
    pub id: u64,
    pub protocol: String,
    pub info: String,
    pub color: Option<PacketColor>,
    pub server_names: Vec<String>,
}

pub(crate) fn configure(command: &mut Command) {
    command.args([
        "-l",
        "--color",
        "-T",
        "psml",
        "-o",
        "gui.column.format:\"No.\",\"%m\",\"Protocol\",\"%p\",\"Info\",\"%i\",\"SNI\",\"%Cus:tls.handshake.extensions_server_name || dtls.handshake.extensions_server_name:0:R\"",
    ]);
}

fn rgb(value: &[u8]) -> Option<[u8; 3]> {
    let value = std::str::from_utf8(value).ok()?.strip_prefix('#')?;
    if value.len() != 6 || !value.is_ascii() {
        return None;
    }
    Some([
        u8::from_str_radix(&value[0..2], 16).ok()?,
        u8::from_str_radix(&value[2..4], 16).ok()?,
        u8::from_str_radix(&value[4..6], 16).ok()?,
    ])
}

/// PSML carries the actual colors selected by Wireshark's ordered coloring rules.
/// The same streaming parser serves file imports and a persistent live dissector.
pub(crate) fn read(
    reader: impl BufRead,
    mut emit: impl FnMut(PacketSummary) -> Result<()>,
) -> Result<()> {
    let mut reader = Reader::from_reader(reader);
    let mut buffer = Vec::new();
    let mut sections: Option<Vec<String>> = None;
    let mut section: Option<String> = None;
    let mut color = None;
    loop {
        match reader.read_event_into(&mut buffer)? {
            Event::Start(e) if e.name().as_ref() == b"packet" => {
                sections = Some(Vec::new());
                let mut fg = None;
                let mut bg = None;
                for attr in e.attributes() {
                    let attr = attr?;
                    match attr.key.as_ref() {
                        b"foreground" => fg = rgb(&attr.value),
                        b"background" => bg = rgb(&attr.value),
                        _ => {}
                    }
                }
                color = fg.zip(bg).map(|(foreground, background)| PacketColor {
                    foreground,
                    background,
                });
            }
            Event::Start(e) if e.name().as_ref() == b"section" && sections.is_some() => {
                section = Some(String::new())
            }
            Event::Empty(e) if e.name().as_ref() == b"section" => {
                if let Some(fields) = &mut sections {
                    fields.push(String::new());
                }
            }
            Event::Text(text) => {
                if let Some(value) = &mut section {
                    let decoded = text.xml_content()?;
                    value.push_str(&quick_xml::escape::unescape(&decoded)?);
                }
            }
            Event::GeneralRef(reference) => {
                if let Some(value) = &mut section {
                    let name = reference.decode()?;
                    value.push_str(&quick_xml::escape::unescape(&format!("&{name};"))?);
                }
            }
            Event::CData(text) => {
                if let Some(value) = &mut section {
                    value.push_str(&text.decode()?);
                }
            }
            Event::End(e) if e.name().as_ref() == b"section" => {
                if let (Some(fields), Some(value)) = (&mut sections, section.take()) {
                    fields.push(value);
                }
            }
            Event::End(e) if e.name().as_ref() == b"packet" => {
                if let Some(fields) = sections.take() {
                    ensure!(fields.len() == 4, "Unexpected packet summary columns");
                    let mut fields = fields.into_iter();
                    emit(PacketSummary {
                        id: fields.next().unwrap().trim().parse()?,
                        protocol: fields.next().unwrap(),
                        info: fields.next().unwrap(),
                        color,
                        server_names: fields
                            .next()
                            .unwrap()
                            .split(',')
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(String::from)
                            .collect(),
                    })?;
                }
            }
            Event::Eof => {
                ensure!(sections.is_none(), "Incomplete packet summary");
                break;
            }
            _ => {}
        }
        buffer.clear();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn psml_preserves_colors_ids_and_escaped_values_across_small_reads() {
        let xml = br##"<psml><structure><section>No.</section></structure><packet foreground='#12272e' background='#e7e6ff'><section>42</section><section>TCP</section><section>A &amp; B &lt; C &#x26; D</section><section>one.example,two.example</section></packet><packet><section>43</section><section>UDP</section><section/><section/></packet></psml>"##;
        let mut rows = Vec::new();
        read(std::io::BufReader::with_capacity(3, &xml[..]), |row| {
            rows.push(row);
            Ok(())
        })
        .unwrap();
        assert_eq!(rows[0].id, 42);
        assert_eq!(rows[0].info, "A & B < C & D");
        assert_eq!(rows[0].color.unwrap().background, [231, 230, 255]);
        assert_eq!(rows[0].server_names, ["one.example", "two.example"]);
        assert_eq!(rows[1].color, None);
        assert!(rows[1].info.is_empty());
        assert!(read(&b"<psml><packet><section>1</section>"[..], |_| Ok(())).is_err());
    }
}
