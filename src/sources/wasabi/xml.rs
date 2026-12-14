//! Just enough XML for S3 and IAM responses: a tree of element names and
//! their text, without attributes or namespaces.

use anyhow::{Result, bail};
use quick_xml::Reader;
use quick_xml::events::Event;

#[derive(Debug, Default, Clone, PartialEq)]
pub struct Node {
    pub name: String,
    pub text: String,
    pub children: Vec<Node>,
}

impl Node {
    /// The first child called `name`.
    pub fn child(&self, name: &str) -> Option<&Node> {
        self.children.iter().find(|c| c.name == name)
    }

    /// Every child called `name`.
    pub fn all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Node> + 'a {
        self.children.iter().filter(move |c| c.name == name)
    }

    /// The text of the first child called `name`, or "".
    pub fn text_of(&self, name: &str) -> &str {
        self.child(name).map_or("", |c| c.text.as_str())
    }

    /// The first element called `name` anywhere below, depth first.
    pub fn find(&self, name: &str) -> Option<&Node> {
        self.children.iter().find_map(|c| {
            if c.name == name {
                Some(c)
            } else {
                c.find(name)
            }
        })
    }

    /// Walk a path of child names, e.g. `["Buckets", "Bucket"]` from the
    /// root yields every bucket.
    pub fn path<'a>(&'a self, path: &[&str]) -> Vec<&'a Node> {
        let mut nodes = vec![self];
        for name in path {
            nodes = nodes
                .into_iter()
                .flat_map(|n| n.children.iter().filter(|c| c.name == *name))
                .collect();
        }
        nodes
    }
}

fn local(name: &[u8]) -> String {
    String::from_utf8_lossy(name).into_owned()
}

pub fn parse(xml: &str) -> Result<Node> {
    let mut reader = Reader::from_str(xml);
    let mut stack: Vec<Node> = Vec::new();
    let mut root: Option<Node> = None;
    loop {
        match reader.read_event()? {
            Event::Start(e) => stack.push(Node {
                name: local(e.local_name().as_ref()),
                ..Default::default()
            }),
            Event::Empty(e) => {
                let n = Node {
                    name: local(e.local_name().as_ref()),
                    ..Default::default()
                };
                match stack.last_mut() {
                    Some(p) => p.children.push(n),
                    None => root = Some(n),
                }
            }
            Event::Text(t) => {
                if let Some(n) = stack.last_mut() {
                    n.text.push_str(&t.decode()?);
                }
            }
            // `&amp;`, `&#38;`: quick-xml hands entity references over on
            // their own.
            Event::GeneralRef(r) => {
                if let Some(n) = stack.last_mut() {
                    if let Some(c) = r.resolve_char_ref()? {
                        n.text.push(c);
                    } else {
                        let name = r.decode()?;
                        match quick_xml::escape::resolve_predefined_entity(&name) {
                            Some(v) => n.text.push_str(v),
                            None => bail!("unknown XML entity &{name};"),
                        }
                    }
                }
            }
            Event::CData(c) => {
                if let Some(n) = stack.last_mut() {
                    n.text.push_str(&String::from_utf8_lossy(&c.into_inner()));
                }
            }
            Event::End(_) => {
                let Some(mut n) = stack.pop() else {
                    bail!("unbalanced XML");
                };
                // Whole text at once: trimming the pieces around an entity
                // would eat the spaces next to it.
                n.text = n.text.trim().to_string();
                match stack.last_mut() {
                    Some(p) => p.children.push(n),
                    None => root = Some(n),
                }
            }
            Event::Eof => break,
            _ => {}
        }
    }
    if !stack.is_empty() {
        bail!("truncated XML");
    }
    root.ok_or_else(|| anyhow::anyhow!("empty XML document"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn buckets() {
        let doc = parse(
            r#"<?xml version="1.0" encoding="UTF-8"?>
            <ListAllMyBucketsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
              <Owner><ID>x</ID></Owner>
              <Buckets>
                <Bucket><Name>a</Name><CreationDate>2026-01-01T00:00:00.000Z</CreationDate></Bucket>
                <Bucket><Name> b &amp; c&#33; </Name></Bucket>
              </Buckets>
            </ListAllMyBucketsResult>"#,
        )
        .unwrap();
        assert_eq!(doc.name, "ListAllMyBucketsResult");
        let names: Vec<_> = doc
            .path(&["Buckets", "Bucket"])
            .iter()
            .map(|b| b.text_of("Name"))
            .collect();
        assert_eq!(names, ["a", "b & c!"]);
        assert_eq!(doc.find("ID").unwrap().text, "x");
    }

    #[test]
    fn empty_root() {
        let doc = parse(r#"<LocationConstraint xmlns="x"/>"#).unwrap();
        assert_eq!(doc.name, "LocationConstraint");
        assert_eq!(doc.text, "");
    }
}
