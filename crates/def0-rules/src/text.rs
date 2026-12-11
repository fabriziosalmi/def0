//! File classification shared by all rules (SPEC §13): which files are source,
//! which are text, which bytes are a known binary format, and how a byte
//! offset maps to a line and column.

use std::borrow::Cow;

use def0_core::engine::{FileInput, InputMode};

const SOURCE_EXT: &[&str] = &[
    "rs", "py", "pyi", "pyw", "js", "mjs", "cjs", "jsx", "ts", "tsx", "mts", "cts", "go", "sh",
    "bash", "zsh", "fish", "ksh", "rb", "php", "java", "kt", "kts", "c", "h", "cc", "cpp", "cxx",
    "hpp", "hh", "cs", "swift", "lua", "pl", "pm", "ps1", "psm1", "scala", "groovy", "gradle",
    "dart", "r", "jl", "ex", "exs", "erl", "hs", "ml", "vue", "svelte", "zig", "nim", "sol",
];
const SOURCE_NAMES: &[&str] = &[
    "makefile",
    "gnumakefile",
    "dockerfile",
    "containerfile",
    "justfile",
    "rakefile",
    "gemfile",
    "vagrantfile",
];
const TEXT_EXT: &[&str] = &[
    "md",
    "markdown",
    "mdc",
    "txt",
    "rst",
    "adoc",
    "json",
    "jsonc",
    "json5",
    "yml",
    "yaml",
    "toml",
    "ini",
    "cfg",
    "conf",
    "xml",
    "html",
    "htm",
    "css",
    "scss",
    "less",
    "svg",
    "csv",
    "tsv",
    "lock",
    "env",
    "properties",
    "code-workspace",
    "prompt",
];
const TEXT_NAMES: &[&str] = &[
    ".gitignore",
    ".gitattributes",
    ".gitmodules",
    ".editorconfig",
    ".npmrc",
    ".yarnrc",
    ".envrc",
    ".cursorrules",
    ".windsurfrules",
    "license",
    "readme",
    "codeowners",
    "rust-toolchain",
];
const MEDIA_EXT: &[&str] = &[
    "png", "jpg", "jpeg", "gif", "webp", "bmp", "ico", "pdf", "mp3", "mp4", "wav", "ogg", "webm",
    "woff", "woff2", "ttf", "otf", "eot",
];

/// Last path component.
#[must_use]
pub fn basename(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// Lowercase extension of the last component, if the name has one (a leading dot is not one).
#[must_use]
pub fn extension(path: &str) -> Option<String> {
    let name = basename(path);
    let (stem, ext) = name.rsplit_once('.')?;
    (!stem.is_empty() && !ext.is_empty()).then(|| ext.to_ascii_lowercase())
}

/// True when `path` ends with the `/`-separated `suffix` on a component boundary,
/// ignoring ASCII case: macOS and Windows file systems are case-insensitive, so
/// `.VSCode/Tasks.json` is what the editor opens as `.vscode/tasks.json`.
#[must_use]
pub fn path_ends_with(path: &str, suffix: &str) -> bool {
    let (p, s) = (path.as_bytes(), suffix.as_bytes());
    p.len() >= s.len()
        && p[p.len() - s.len()..].eq_ignore_ascii_case(s)
        && (p.len() == s.len() || p[p.len() - s.len() - 1] == b'/')
}

/// Last path component, ASCII-lowercased (see [`path_ends_with`]).
#[must_use]
pub fn basename_lower(path: &str) -> String {
    basename(path).to_ascii_lowercase()
}

fn name_in(path: &str, names: &[&str]) -> bool {
    let name = basename(path).to_ascii_lowercase();
    names
        .iter()
        .any(|n| name == *n || name.starts_with(&format!("{n}.")))
}

fn ext_in(path: &str, exts: &[&str]) -> bool {
    extension(path).is_some_and(|e| exts.contains(&e.as_str()))
}

/// Programming-language source file.
#[must_use]
pub fn is_source(path: &str) -> bool {
    ext_in(path, SOURCE_EXT) || name_in(path, SOURCE_NAMES)
}

/// Source, text or a well-known text file name.
#[must_use]
pub fn is_text_named(path: &str) -> bool {
    is_source(path) || ext_in(path, TEXT_EXT) || name_in(path, TEXT_NAMES)
}

/// Extension that promises media (images, audio, fonts, PDF).
#[must_use]
pub fn is_media_named(path: &str) -> bool {
    ext_in(path, MEDIA_EXT)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Magic {
    Executable,
    Archive,
    Media,
}

fn at(c: &[u8], off: usize, sig: &[u8]) -> bool {
    c.get(off..off + sig.len()) == Some(sig)
}

/// Known binary format by its leading bytes.
#[must_use]
pub fn magic(c: &[u8]) -> Option<Magic> {
    const EXEC: &[&[u8]] = &[
        b"\x7fELF",
        b"\xfe\xed\xfa\xce",
        b"\xfe\xed\xfa\xcf",
        b"\xce\xfa\xed\xfe",
        b"\xcf\xfa\xed\xfe",
        b"\xca\xfe\xba\xbe",
        b"\0asm",
        b"dex\n", // Android Dalvik
    ];
    const ARCHIVE: &[&[u8]] = &[
        b"\x1f\x8b",
        b"\xfd7zXZ\0",
        b"\x28\xb5\x2f\xfd",
        b"PK\x03\x04",
        b"PK\x05\x06",
        b"7z\xbc\xaf\x27\x1c",
        b"Rar!\x1a\x07",
        b"]\0\0",                            // lzma-alone (xz backdoor test files)
        b"!<arch>\n",                        // ar: static libraries, .deb
        b"\x04\x22\x4d\x18",                 // lz4 frame
        b"\x1f\x9d",                         // compress (.Z)
        b"\x1f\xa0",                         // LZH compress
        b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", // OLE: MSI, legacy Office
    ];
    const MEDIA: &[&[u8]] = &[
        b"\x89PNG\r\n\x1a\n",
        b"\xff\xd8\xff",
        b"GIF87a",
        b"GIF89a",
        b"%PDF-",
        b"\0\0\x01\0",
        b"wOFF",
        b"wOF2",
        b"\0\x01\0\0",
        b"OTTO",
        b"SQLite format 3\0",
        b"OggS",
        b"ID3",
    ];
    if EXEC.iter().any(|s| c.starts_with(s)) || is_pe(c) {
        return Some(Magic::Executable);
    }
    if ARCHIVE.iter().any(|s| c.starts_with(s))
        || zip_trailer(c)
        || (c.starts_with(b"BZh") && c.get(3).is_some_and(|d| (b'1'..=b'9').contains(d)))
        || at(c, 257, b"ustar")
    {
        return Some(Magic::Archive);
    }
    if MEDIA.iter().any(|s| c.starts_with(s))
        || (c.starts_with(b"RIFF") && (at(c, 8, b"WEBP") || at(c, 8, b"WAVE")))
        || at(c, 4, b"ftyp")
    {
        return Some(Magic::Media);
    }
    None
}

/// A ZIP end-of-central-directory record that ends exactly at the end of the
/// file: a ZIP appended to an image or a text file still runs (`python x.png`).
fn zip_trailer(c: &[u8]) -> bool {
    const EOCD: &[u8] = b"PK\x05\x06";
    const FIXED: usize = 22;
    let start = c.len().saturating_sub(FIXED + usize::from(u16::MAX));
    let Some(tail) = c.get(start..) else {
        return false;
    };
    tail.windows(EOCD.len()).enumerate().any(|(i, w)| {
        let at = start + i;
        w == EOCD
            && c.get(at + 20..at + 22).is_some_and(|l| {
                at + FIXED + usize::from(u16::from_le_bytes([l[0], l[1]])) == c.len()
            })
    })
}

/// "MZ" alone is too weak (text can start with it); require the PE signature it points to.
fn is_pe(c: &[u8]) -> bool {
    if !c.starts_with(b"MZ") {
        return false;
    }
    let Some(off) = c.get(0x3c..0x40) else {
        return false;
    };
    let off = u32::from_le_bytes([off[0], off[1], off[2], off[3]]);
    usize::try_from(off).is_ok_and(|o| at(c, o, b"PE\0\0"))
}

/// Magic of a file, when its content starts at the file's first byte: in
/// `Whole` mode, and in `Fragment` mode when the first added line is line 1.
#[must_use]
pub fn file_magic(file: &FileInput<'_>) -> Option<Magic> {
    let content = file.content?;
    (file.mode == InputMode::Whole || file.first_line == 1)
        .then(|| magic(content))
        .flatten()
}

/// Bytes git also treats as binary: a NUL in the first 8000 bytes.
fn looks_binary(c: &[u8]) -> bool {
    c.iter().take(8000).any(|&b| b == 0)
}

/// UTF-16 or UTF-32 text with a byte order mark, as editors and PowerShell read it.
fn decode_wide(c: &[u8]) -> Option<String> {
    let utf32 = |r: &[u8], be: bool| -> String {
        r.as_chunks::<4>()
            .0
            .iter()
            .map(|&a| {
                if be {
                    u32::from_be_bytes(a)
                } else {
                    u32::from_le_bytes(a)
                }
            })
            .map(|u| char::from_u32(u).unwrap_or('\u{FFFD}'))
            .collect()
    };
    let utf16 = |r: &[u8], be: bool| -> String {
        let units: Vec<u16> = r
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&a| {
                if be {
                    u16::from_be_bytes(a)
                } else {
                    u16::from_le_bytes(a)
                }
            })
            .collect();
        String::from_utf16_lossy(&units)
    };
    // UTF-32 LE first: its BOM starts with the UTF-16 LE one.
    if let Some(r) = c.strip_prefix(b"\xff\xfe\0\0") {
        return Some(utf32(r, false));
    }
    if let Some(r) = c.strip_prefix(b"\0\0\xfe\xff") {
        return Some(utf32(r, true));
    }
    if let Some(r) = c.strip_prefix(b"\xff\xfe") {
        return Some(utf16(r, false));
    }
    c.strip_prefix(b"\xfe\xff").map(|r| utf16(r, true))
}

/// The text Unicode rules read (SPEC §13): UTF-16/32 with a BOM is decoded,
/// UTF-8 is decoded lossily unless the bytes are binary (a known magic, or a
/// NUL early on in a file whose name does not promise text). `None` for binary.
#[must_use]
pub fn decode<'a>(file: &FileInput<'a>) -> Option<Cow<'a, str>> {
    let content = file.content?;
    if file_magic(file).is_some() {
        return None;
    }
    if (file.mode == InputMode::Whole || file.first_line == 1)
        && let Some(wide) = decode_wide(content)
    {
        return Some(Cow::Owned(wide));
    }
    if is_text_named(file.path.as_match()) || !looks_binary(content) {
        return Some(String::from_utf8_lossy(content));
    }
    None
}

/// 1-based line and column (in characters) of a byte offset in `text`.
#[must_use]
pub fn position(text: &str, offset: usize) -> (u32, u32) {
    let head = text.get(..offset).unwrap_or(text);
    let line = head.bytes().filter(|&b| b == b'\n').count() + 1;
    let line_start = head.rfind('\n').map_or(0, |i| i + 1);
    let col = head.get(line_start..).map_or(0, |s| s.chars().count()) + 1;
    (
        u32::try_from(line).unwrap_or(u32::MAX),
        u32::try_from(col).unwrap_or(u32::MAX),
    )
}

/// 1-based line of a byte offset in raw bytes.
#[must_use]
pub fn line_of(bytes: &[u8], offset: usize) -> u32 {
    let head = bytes.get(..offset).unwrap_or(bytes);
    u32::try_from(head.iter().filter(|&&b| b == b'\n').count() + 1).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classification() {
        assert!(
            is_source("src/main.rs") && is_source("Makefile") && is_source("docker/Dockerfile.dev")
        );
        assert!(!is_source("README.md") && is_text_named("README.md") && is_text_named(".envrc"));
        assert!(is_media_named("a/b.PNG") && !is_media_named("a.rs"));
        assert_eq!(extension(".envrc"), None);
        assert_eq!(extension("a.tar.GZ").as_deref(), Some("gz"));
        assert!(path_ends_with(".vscode/tasks.json", ".vscode/tasks.json"));
        assert!(path_ends_with("x/.vscode/tasks.json", ".vscode/tasks.json"));
        assert!(!path_ends_with("x.vscode/tasks.json", ".vscode/tasks.json"));
    }

    #[test]
    fn magic_detection() {
        assert_eq!(magic(b"\x7fELF\x02\x01"), Some(Magic::Executable));
        assert_eq!(magic(b"\x89PNG\r\n\x1a\n...."), Some(Magic::Media));
        assert_eq!(magic(b"\xfd7zXZ\0..."), Some(Magic::Archive));
        assert_eq!(magic(b"MZ is a text that starts like a PE"), None);
        let mut pe = vec![0u8; 0x80];
        pe[0] = b'M';
        pe[1] = b'Z';
        pe[0x3c] = 0x40;
        pe[0x40..0x44].copy_from_slice(b"PE\0\0");
        assert_eq!(magic(&pe), Some(Magic::Executable));
        assert_eq!(magic(b"BZh9"), Some(Magic::Archive));
        assert_eq!(magic(b"BZhello"), None);
        assert_eq!(magic(b"plain text"), None);
    }

    #[test]
    fn positions() {
        assert_eq!(position("ab\ncd\u{e4}x", 7), (2, 4));
        assert_eq!(position("abc", 0), (1, 1));
        assert_eq!(line_of(b"a\nb\nc", 4), 3);
    }

    #[test]
    fn wide_encodings() {
        let le: Vec<u8> = b"\xff\xfe"
            .iter()
            .copied()
            .chain("a\u{202E}".encode_utf16().flat_map(u16::to_le_bytes))
            .collect();
        let be: Vec<u8> = b"\xfe\xff"
            .iter()
            .copied()
            .chain("a\u{202E}".encode_utf16().flat_map(u16::to_be_bytes))
            .collect();
        let le32: Vec<u8> = b"\xff\xfe\0\0"
            .iter()
            .copied()
            .chain(
                "a\u{E0041}"
                    .chars()
                    .flat_map(|c| u32::from(c).to_le_bytes()),
            )
            .collect();
        assert_eq!(decode_wide(&le).as_deref(), Some("a\u{202E}"));
        assert_eq!(decode_wide(&be).as_deref(), Some("a\u{202E}"));
        assert_eq!(decode_wide(&le32).as_deref(), Some("a\u{E0041}"));
        assert_eq!(decode_wide(b"plain"), None);
    }

    #[test]
    fn zip_trailer_must_end_the_file() {
        let mut z = b"text".to_vec();
        z.extend_from_slice(b"PK\x05\x06");
        z.extend_from_slice(&[0; 16]);
        z.extend_from_slice(&[0, 0]);
        assert!(zip_trailer(&z));
        z.push(b'x');
        assert!(!zip_trailer(&z), "one trailing byte breaks the record");
    }
}
