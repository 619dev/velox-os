use std::{
    fs::{self, File},
    io::{self, Write},
    path::Path,
};
use unicode_segmentation::UnicodeSegmentation;
pub const ROOT: &str = "/var/lib/velox-draft/document";
const LIMIT: usize = 4096;
#[derive(Default, Clone, PartialEq, Debug)]
pub struct Field {
    pub body: String,
    pub anchor: usize,
    pub cursor: usize,
}
impl Field {
    pub fn range(&self) -> std::ops::Range<usize> {
        self.anchor.min(self.cursor)..self.anchor.max(self.cursor)
    }
    fn boundary(&self, n: usize) -> bool {
        n == self.body.len() || self.body.grapheme_indices(true).any(|(i, _)| i == n)
    }
    fn prev(&self) -> usize {
        self.body[..self.cursor]
            .grapheme_indices(true)
            .next_back()
            .map_or(0, |(i, _)| i)
    }
    pub fn before(&self) -> u32 {
        if self.range().is_empty() {
            (self.cursor - self.prev()) as u32
        } else {
            self.range().len() as u32
        }
    }
    pub fn step(&mut self, right: bool, select: bool) {
        self.cursor = if right {
            self.cursor
                + self.body[self.cursor..]
                    .graphemes(true)
                    .next()
                    .map_or(0, str::len)
        } else {
            self.prev()
        };
        if !select {
            self.anchor = self.cursor;
        }
    }
    pub fn replace(&mut self, s: &str, delete: u32) -> bool {
        self.replace_until(s, delete, LIMIT)
    }
    pub fn replace_until(&mut self, s: &str, delete: u32, limit: usize) -> bool {
        let mut range = self.range();
        if delete > 0 {
            if self.before() != delete {
                return false;
            }
            if range.is_empty() {
                range.start = self.prev();
            }
        }
        if self.body.len() - range.len() + s.len() > limit {
            return false;
        }
        let end = range.start + s.len();
        self.body.replace_range(range, s);
        self.cursor = self
            .body
            .grapheme_indices(true)
            .map(|(i, _)| i)
            .find(|i| *i >= end)
            .unwrap_or(self.body.len());
        self.anchor = self.cursor;
        true
    }
}
#[derive(Default, Clone, Debug, PartialEq)]
pub struct Draft {
    pub fields: [Field; 2],
    pub revision: u64,
    pub current: usize,
}
impl Draft {
    pub fn read(path: &Path) -> io::Result<Self> {
        let bytes = fs::read(path)?;
        let mut data = bytes.as_slice();
        let bad = || io::Error::from(io::ErrorKind::InvalidData);
        fn number(s: &mut &[u8]) -> io::Result<u64> {
            use io::Read;
            let mut a = [0; 8];
            s.read_exact(&mut a)?;
            Ok(u64::from_le_bytes(a))
        }
        if number(&mut data)? != 0x564c5801 {
            return Err(bad());
        }
        let mut d = Self {
            revision: number(&mut data)?,
            current: number(&mut data)? as usize,
            ..Default::default()
        };
        if d.current > 1 {
            return Err(bad());
        }
        for f in &mut d.fields {
            f.cursor = number(&mut data)? as usize;
            f.anchor = number(&mut data)? as usize;
            let n = number(&mut data)? as usize;
            if n > LIMIT || data.len() < n {
                return Err(bad());
            }
            f.body = std::str::from_utf8(&data[..n])
                .map_err(|_| bad())?
                .to_owned();
            data = &data[n..];
            if !f.boundary(f.cursor) || !f.boundary(f.anchor) {
                return Err(bad());
            }
        }
        if !data.is_empty() {
            return Err(bad());
        }
        Ok(d)
    }
    pub fn save(&mut self, path: &Path) -> io::Result<()> {
        let dir = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
        match Self::read(path) {
            Ok(v) if v.revision != self.revision => return Err(io::ErrorKind::AlreadyExists.into()),
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        let next = self
            .revision
            .checked_add(1)
            .ok_or(io::ErrorKind::InvalidData)?;
        let mut file = tempfile::NamedTempFile::new_in(dir)?;
        for n in [0x564c5801, next, self.current as u64] {
            file.write_all(&n.to_le_bytes())?;
        }
        for f in &self.fields {
            for n in [f.cursor, f.anchor, f.body.len()] {
                file.write_all(&(n as u64).to_le_bytes())?;
            }
            file.write_all(f.body.as_bytes())?;
        }
        file.as_file().sync_all()?;
        file.persist(path)?;
        self.revision = next;
        File::open(dir)?.sync_all()
    }
}
#[test]
fn boundaries() {
    for value in ["e\u{301}", "🙂", "👩‍👧", "🇨🇳", "中"] {
        let mut f = Field::default();
        f.replace(value, 0);
        assert!(!f.replace("", 1));
        assert!(f.replace("", f.before()));
        assert!(f.body.is_empty());
    }
}
#[test]
fn recovery() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("doc");
    let mut d = Draft::default();
    let mut old = d.clone();
    d.fields[0].replace("你好🙂", 0);
    d.fields[0].anchor = 3;
    d.save(&p).unwrap();
    assert!(old.save(&p).is_err());
    fs::write(p.with_extension("tmp"), b"partial").unwrap();
    assert_eq!(Draft::read(&p).unwrap(), d);
    d.fields[0].replace("海", 0);
    assert_eq!(d.fields[0].body, "你海");
    assert!(d.save(&dir.path().join("missing/file")).is_err());
    assert_eq!(Draft::read(&p).unwrap().revision, 1);
}
