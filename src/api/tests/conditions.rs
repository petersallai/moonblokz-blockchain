//! No conditional compilation outside a fixed list (FR62, DEC-634, DEC-663):
//! what runs in the tests and in the simulator is the source that ships on the
//! device. The test reads the crates that decide what the chain is, with their
//! manifests and cargo settings (DEC-664). It checks where a condition stands,
//! not what the code under it does.
//!
//! It reads the text, which `rustfmt` keeps in one form: an attribute in the
//! first column stands before an item, one indented by four columns in an
//! `impl` before a method, and any other inside a function.
//!
//! Not looked for: `debug_assert!`, which decides nothing (DEC-511), and flags
//! given in the environment (`RUSTFLAGS`).

use std::fs;
use std::path::{Path, PathBuf};
use std::string::String;
use std::vec::Vec;

/// The crates under the strict list.
const STRICT: [&str; 5] = [
    "moonblokz-blockchain",
    "moonblokz-mempool",
    "moonblokz-vote",
    "moonblokz-configuration",
    "moonblokz-vm",
];

/// The crates that also depend on the signature scheme and the block size,
/// which both sides of a comparison share (DEC-663).
const TIERED: [&str; 2] = ["moonblokz-chain-types", "moonblokz-crypto-lib"];

const TIERS: [&str; 6] = [
    "feature=\"schnorr\"",
    "feature=\"bls\"",
    "feature=\"bls-min-sig\"",
    "feature=\"bls-min-pk\"",
    "feature=\"block-size-2015\"",
    "feature=\"block-size-65536\"",
];

/// The two places where a test changes a value inside a production function:
/// the file and how the statement starts.
const NAMED: [(&str, &str); 2] = [
    (
        "api/grace.rs",
        "let k = if crate::approval::test_seams::grace_admits()",
    ),
    (
        "api/proposer.rs",
        "let room = crate::approval::test_seams::payload_room(room);",
    ),
];

/// All that a crate's `.cargo/config.toml` may say (DEC-664): Miri cannot run
/// the SHA-256 instructions of the processor.
const SETTINGS: [&str; 2] = [
    "[target.'cfg(miri)']",
    "rustflags = [\"--cfg\", 'sha2_backend=\"soft\"']",
];

/// A statement that only counts, for a test.
const COUNTS: &str = "crate::approval::test_seams::count(";

/// The text in the outermost parentheses of `text`, without blanks, and what
/// follows them.
fn condition(text: &str) -> (String, &str) {
    let (mut depth, mut inside) = (0, String::new());
    for (at, c) in text.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => depth -= 1,
            _ => {}
        }
        if depth == 0 {
            return (inside.split_off(1), &text[at + 1..]);
        }
        if !c.is_whitespace() {
            inside.push(c);
        }
    }
    panic!("an open parenthesis: {text}");
}

/// Whether the condition holds in tests only.
fn is_test(text: &str) -> bool {
    ["test", "any(test,feature=\"test-oracle\")"].contains(&text)
        || (text.starts_with("all(test,") && condition(&text[3..]).1.is_empty())
}

/// Whether the condition asks for nothing but the scheme and the block size.
fn is_tier(condition: &str) -> bool {
    let mut rest = String::from(condition);
    for tier in TIERS {
        rest = rest.replace(tier, "");
    }
    for word in ["any(", "all(", "not(", ")", ","] {
        rest = rest.replace(word, "");
    }
    rest.is_empty() && condition.contains("feature=")
}

/// `text` without comments; every line keeps its place.
fn without_comments(text: &str) -> String {
    let (mut out, mut rest) = (String::new(), text);
    while let Some(c) = rest.chars().next() {
        let quoted = rest.trim_start_matches('#');
        let hashes = &rest[..rest.len() - quoted.len()];
        let raw = quoted.starts_with('"') && (out.ends_with('r') || !hashes.is_empty());
        let len = if rest.starts_with("//") {
            rest.find('\n').unwrap_or(rest.len())
        } else if rest.starts_with("/*") {
            let mut depth = 0;
            let mut ends = rest.char_indices().filter_map(|(at, _)| {
                let two = rest.get(at..at + 2)?;
                depth += i32::from(two == "/*") - i32::from(two == "*/");
                (two == "*/" && depth == 0).then_some(at + 2)
            });
            ends.next().expect("the comment's end")
        } else if raw {
            let end = std::format!("\"{hashes}");
            let body = hashes.len() + 1;
            body + rest[body..].find(&end).expect("the text's end") + end.len()
        } else if c == '"' {
            let mut escaped = false;
            let mut ends = rest.char_indices().skip(1).filter(|(_, c)| {
                let end = *c == '"' && !escaped;
                escaped = *c == '\\' && !escaped;
                end
            });
            ends.next().expect("the text's end").0 + 1
        } else if rest.starts_with("'\"'") || rest.starts_with("'/'") {
            3
        } else {
            c.len_utf8()
        };
        let (part, after) = rest.split_at(len);
        if part.starts_with("//") || part.starts_with("/*") {
            out.extend(part.chars().filter(|c| *c == '\n'));
        } else {
            out.push_str(part);
        }
        rest = after;
    }
    out
}

/// `item` without its visibility.
fn bare(item: &str) -> &str {
    match item.strip_prefix("pub") {
        Some(rest) if rest.starts_with('(') => condition(rest).1.trim_start(),
        Some(rest) if rest.starts_with(' ') => rest.trim_start(),
        _ => item,
    }
}

/// The module in a file of its own that `line` names.
fn module(line: &str) -> Option<&str> {
    bare(line.trim()).strip_prefix("mod ")?.strip_suffix(';')
}

/// Whether line `at`, indented by four columns, stands in an `impl` that is of
/// no trait: a method for tests there replaces none.
fn in_own_impl(lines: &[&str], at: usize) -> bool {
    let outer = |line: &&str| !line.is_empty() && !line.starts_with([' ', '#', ')', '>', '{', ']']);
    let start = (0..at)
        .rev()
        .find(|&i| outer(&lines[i]) && lines[i] != "where");
    let start = start.expect("what the line stands in");
    let head = lines[start..at].join(" ");
    let head = head.split('{').next().unwrap_or("");
    head.starts_with("impl") && !head.contains(" for ")
}

struct Source<'a> {
    /// The path below the crate's `src`.
    name: &'a str,
    tiered: bool,
}

/// What stands in a source file.
#[derive(Default)]
struct Read {
    /// The conditions outside the list.
    found: Vec<String>,
    /// The modules in files of their own, and those of them for tests only.
    modules: Vec<String>,
    for_tests: Vec<String>,
}

impl Source<'_> {
    fn read(&self, text: &str) -> Read {
        let mut read = Read::default();
        let text = without_comments(text);
        let lines: Vec<&str> = text.lines().map(str::trim_end).collect();
        // The end of a module that is for tests only.
        let mut skip = 0;
        for (at, line) in lines.iter().enumerate() {
            if at < skip {
                continue;
            }
            if let Some(module) = module(line) {
                read.modules.push(module.into());
            }
            for word in [
                "cfg_if!",
                "cfg_select!",
                "#[path",
                "include!",
                "option_env!",
            ] {
                if line.contains(word) {
                    read.found
                        .push(self.at(at, line, "hides a condition or a file"));
                }
            }
            for word in ["cfg", "cfg_attr"] {
                for start in find_words(line, word) {
                    let rest = lines[at..].join("\n");
                    let rest = &rest[start + word.len()..];
                    let (macro_call, inside) = match rest.strip_prefix('!') {
                        Some(inside) => (true, inside),
                        None => (false, rest),
                    };
                    if !inside.starts_with('(') {
                        if macro_call {
                            read.found.push(self.at(at, line, "a condition"));
                        }
                        continue;
                    }
                    let (condition, after) = condition(inside);
                    let after = after.trim_start_matches(']').trim_start();
                    let bad = if word == "cfg_attr" {
                        (!is_harmless_attribute(&condition)).then_some("an attribute")
                    } else {
                        self.judge(&condition, macro_call, after, &lines, at)
                    };
                    if let Some(what) = bad {
                        read.found.push(self.at(at, line, what));
                    }
                    // A test module: its content, or the line that names its file.
                    let item = bare(item(after));
                    if word == "cfg" && is_test(&condition) && item.starts_with("mod ") {
                        let head = item.split(['{', ';']).next().unwrap_or("");
                        let named = (at..lines.len()).find(|&i| lines[i].contains(head));
                        let named = named.expect("the module's line");
                        read.for_tests
                            .extend(module(lines[named]).map(String::from));
                        skip = if lines[named].ends_with([';', '}']) {
                            named + 1
                        } else {
                            let end = (named..lines.len()).find(|&i| lines[i] == "}");
                            end.expect("the module's end") + 1
                        };
                    }
                }
            }
        }
        read
    }

    fn at(&self, at: usize, line: &str, what: &str) -> String {
        std::format!("{}:{}: {what}: {}", self.name, at + 1, line.trim())
    }

    /// What is wrong with a `cfg` or `cfg!`; `after` is the text behind it.
    fn judge(
        &self,
        condition: &str,
        macro_call: bool,
        after: &str,
        lines: &[&str],
        at: usize,
    ) -> Option<&'static str> {
        let logging = ["feature=\"logging\"", "not(feature=\"logging\")"].contains(&condition);
        if (self.name == "logging.rs" && logging) || (self.tiered && is_tier(condition)) {
            return None;
        }
        let test = is_test(condition);
        if macro_call || !(test || condition == "feature=\"introspection\"") {
            return Some("a condition");
        }
        let next = item(after);
        let named = |(file, start): &(&str, &str)| self.name == *file && next.starts_with(start);
        let line = lines[at];
        let method = bare(next);
        let allowed = match line.len() - line.trim_start().len() {
            0 => true,
            4 if method.starts_with("fn ") || method.starts_with("const fn ") => {
                in_own_impl(lines, at)
            }
            _ => test && (next.starts_with(COUNTS) || NAMED.iter().any(named)),
        };
        (!allowed).then_some("inside a function")
    }
}

/// Whether a `cfg_attr` only derives for tests, or silences the compiler.
fn is_harmless_attribute(text: &str) -> bool {
    let derives = text.split_once(",derive").is_some_and(|(when, derive)| {
        is_test(when) && derive.starts_with('(') && condition(derive).1.is_empty()
    });
    derives || text == "not(test),allow(dead_code)"
}

/// What an attribute stands before, without further attributes.
fn item(after: &str) -> &str {
    let mut next = after;
    while next.starts_with("#[") {
        next = next.split_once(']').map_or("", |(_, next)| next);
        next = next.trim_start();
    }
    next
}

/// Where `word` starts in `line`, as a word of its own.
fn find_words(line: &str, word: &str) -> Vec<usize> {
    let part = |c: char| c.is_alphanumeric() || c == '_';
    line.match_indices(word)
        .map(|(at, _)| at)
        .filter(|&at| !line[..at].ends_with(part) && !line[at + word.len()..].starts_with(part))
        .collect()
}

/// What `Cargo.toml` can do in the place of a condition: a table or a key for
/// a target, a build script, another root than `src/lib.rs`.
fn manifest(text: &str) -> Vec<String> {
    let mut table = String::new();
    let mut found = Vec::new();
    for (at, line) in text.lines().enumerate() {
        let plain: String = line.split_whitespace().collect();
        if plain.starts_with('[') {
            table.clone_from(&plain);
        }
        let key = plain.trim_start_matches('[').replace('"', "");
        if key.starts_with("target.")
            || key.starts_with("target]")
            || key.starts_with("build=")
            || (table == "[lib]" && key.starts_with("path="))
        {
            found.push(std::format!("Cargo.toml:{}: {line}", at + 1));
        }
    }
    found
}

/// The files below `folder` that end in `.rs`.
fn sources(folder: &Path) -> Vec<PathBuf> {
    let mut all = Vec::new();
    for entry in fs::read_dir(folder).expect("a folder") {
        let path = entry.expect("an entry").path();
        if path.is_dir() {
            all.extend(sources(&path));
        } else if path.extension().is_some_and(|end| end == "rs") {
            all.push(path);
        }
    }
    all
}

/// What a crate does outside the list. It is read from its `lib.rs` along its
/// modules; the files of the modules for tests are only followed, and a file
/// that no module names is reported.
fn read_crate(root: &Path, tiered: bool) -> Vec<String> {
    let src = root.join("src");
    let mut found = Vec::new();
    let mut unread = sources(&src);
    let mut open = std::vec![(src.join("lib.rs"), false)];
    while let Some((path, for_tests)) = open.pop() {
        unread.retain(|file| *file != path);
        let text = fs::read_to_string(&path).expect("a source file");
        let name = path.strip_prefix(&src).expect("below src");
        let name = name.to_str().expect("a plain name");
        let modules: Vec<(String, bool)> = if for_tests {
            let text = without_comments(&text);
            let all = text.lines().filter_map(module);
            all.map(|name| (name.into(), true)).collect()
        } else {
            let read = Source { name, tiered }.read(&text);
            found.extend(read.found);
            let tests = read.for_tests.into_iter().map(|name| (name, true));
            let all = read.modules.into_iter().map(|name| (name, false));
            all.chain(tests).collect()
        };
        // `lib.rs` and `mod.rs` name files beside them, others below them.
        let beside = name.ends_with("lib.rs") || name.ends_with("mod.rs");
        let place = if beside {
            path.parent().expect("a folder").to_path_buf()
        } else {
            path.with_extension("")
        };
        for (module, for_tests) in modules {
            let file = place.join(&module).with_extension("rs");
            let file = if file.exists() {
                file
            } else {
                place.join(module).join("mod.rs")
            };
            open.push((file, for_tests));
        }
    }
    let unread = unread
        .iter()
        .map(|file| std::format!("{}: no module names it", file.display()));
    found.extend(unread);
    let cargo = fs::read_to_string(root.join("Cargo.toml")).expect("a manifest");
    found.extend(manifest(&cargo));
    if root.join("build.rs").exists() {
        found.push("build.rs: a build script".into());
    }
    for name in [".cargo/config.toml", ".cargo/config"] {
        let settings = fs::read_to_string(root.join(name)).unwrap_or_default();
        for (at, line) in settings.lines().enumerate() {
            let line = line.trim();
            if !(line.is_empty() || line.starts_with('#') || SETTINGS.contains(&line)) {
                found.push(std::format!("{name}:{}: a setting: {line}", at + 1));
            }
        }
    }
    found
}

#[test]
fn nothing_is_compiled_conditionally_outside_the_list() {
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR")).parent();
    let workspace = workspace.expect("the linked crates lie side by side");
    let mut found = Vec::new();
    for name in STRICT.iter().chain(&TIERED) {
        let of = read_crate(&workspace.join(name), TIERED.contains(name));
        found.extend(of.iter().map(|what| std::format!("{name}/{what}")));
    }
    assert!(
        found.is_empty(),
        "conditional compilation that DEC-634 does not allow:\n{}",
        found.join("\n")
    );
}

/// Each class of forbidden condition is found, and each allowed one is not.
#[test]
fn every_forbidden_condition_is_found() {
    let strict = |name| Source {
        name,
        tiered: false,
    };
    let found = |source: Source, text: &str| source.read(text).found.len();
    let forbidden = [
        "#[cfg(target_arch = \"arm\")]\nfn a() {}",
        "#[cfg(target_pointer_width = \"32\")]\nfn a() {}",
        "#[cfg(unix)]\nfn a() {}",
        "#[cfg(not(test))]\nfn a() {}",
        "#[cfg(debug_assertions)]\nfn a() {}",
        "#[cfg(any(test, feature = \"simulator\"))]\nfn a() {}",
        "#[cfg(\n    any(\n        test,\n        unix\n    )\n)]\nfn a() {}",
        "    if cfg!(test) {",
        "const A: bool = cfg!(test);",
        "    if cfg!(target_os = \"none\") {",
        "fn a() {\n    #[cfg(test)]\n    return true;",
        "fn a() {\n    #[cfg(test)]\n    const K: u32 = 1;",
        "        #[cfg(test)]\n        let k = 1;",
        "        #[cfg(test)]\n        fn shadow() {}",
        "#[cfg_attr(target_arch = \"arm\", inline(never))]\nfn a() {}",
        "#[cfg_attr(test, inline(never))]\nfn a() {}",
        "#[cfg_attr(unix, derive(Debug))]\nstruct A;",
        "cfg_if! {",
        "#[path = \"other.rs\"]\nmod a;",
        "include!(\"other.rs\");",
        // After a test module the reading goes on.
        "#[cfg(test)]\nmod tests {\n    fn a() {}\n}\n#[cfg(unix)]\nfn b() {}",
        "#[cfg(test)]\nmod tests;\n#[cfg(unix)]\nfn b() {}",
        "#[cfg(test)]\nmod tests {}\n#[cfg(unix)]\nfn b() {}\nmod c {\n}",
        // Four columns deep, but no method of the crate's own type.
        "fn a() {\n    #[cfg(test)]\n    fn shadow() {}",
        "impl A for B {\n    #[cfg(test)]\n    fn a() {}",
        "impl<\n    const N: usize,\n> A<N> for B<N>\nwhere\n    B: C,\n{\n    #[cfg(test)]\n    fn a() {}",
        // Behind something that is allowed, or that hides it.
        "#[cfg(test)] #[cfg(unix)]\nfn a() {}",
        "#[cfg_attr(test, derive(Debug), inline(never))]\nstruct A;",
        "#[cfg_attr(all(test, unix), inline(never), derive(Debug))]\nstruct A;",
        "#[cfg(all(test, unix), unix)]\nfn a() {}",
        "#[cfg(not(feature = \"introspection\"))]\nfn a() {}",
        "#[cfg(any())]\nfn a() {}",
        "    if cfg![unix] {",
        "    if cfg! { unix } {",
        "    let a = (\"http://\", cfg!(unix));",
        "    let a = (r#\"\"//\"#, '\"', cfg!(unix));",
        "    let a = /* // */ cfg!(unix);",
        "    let a = option_env!(\"SIMULATOR\");",
    ];
    for text in forbidden {
        assert_eq!(found(strict("x.rs"), text), 1, "{text}");
        let tiered = Source {
            name: "x.rs",
            tiered: true,
        };
        assert_eq!(found(tiered, text), 1, "{text}");
    }
    // The scheme, the block size and the log: only in their own places.
    let tiers = "#[cfg(all(feature = \"schnorr\", not(feature = \"block-size-2015\")))]\nfn a() {}";
    let log = "    if cfg!(feature = \"logging\") {";
    let tiered = |name| Source { name, tiered: true };
    assert_eq!(found(strict("x.rs"), tiers), 1);
    assert_eq!(found(strict("logging.rs"), tiers), 1);
    assert_eq!(found(tiered("x.rs"), tiers), 0);
    assert_eq!(found(strict("x.rs"), log), 1);
    assert_eq!(found(strict("api/logging.rs"), log), 1);
    assert_eq!(found(tiered("x.rs"), log), 1);
    assert_eq!(found(strict("logging.rs"), log), 0);
    // Each condition of a line counts.
    let two = "    if cfg!(feature = \"schnorr\") && cfg!(unix) {";
    assert_eq!(found(tiered("x.rs"), two), 1);
    let two = "    if cfg!(feature = \"logging\") && cfg!(unix) {";
    assert_eq!(found(strict("logging.rs"), two), 1);
    // The two named places stand for themselves and for no other file.
    for (file, start) in NAMED {
        let text = std::format!("        #[cfg(test)]\n        {start}");
        assert_eq!(found(strict(file), &text), 0);
        assert_eq!(found(strict("x.rs"), &text), 1);
    }
    for text in [
        "#[cfg(feature = \"introspection\")]\npub fn a() {}",
        "impl A {\n    #[cfg(any(test, feature = \"test-oracle\"))]\n    pub fn new() -> Self {",
        "impl<\n    const N: usize,\n> A<N>\n{\n    #[cfg(test)]\n    pub(crate) fn a() {}",
        "#[cfg_attr(any(test, feature = \"test-oracle\"), derive(PartialEq, Eq))]",
        "#[cfg_attr(not(test), allow(dead_code))]\nfn a() {}",
        "        #[cfg(test)]\n        crate::approval::test_seams::count(&A);",
        "#[cfg(test)]\nmod tests {\n    #[cfg(unix)]\n    fn a() {}\n}",
        "// #[cfg(unix)]\nfn a() {}",
        "/* /* */ #[cfg(unix)]\n*/\nfn a() {}",
        "fn a(cfg: u8) { use_cfg(cfg) }",
    ] {
        assert_eq!(found(strict("x.rs"), text), 0, "{text}");
    }
    for text in [
        "[target.'cfg(unix)'.dependencies]",
        "[ target . 'cfg(unix)' . dependencies ]",
        "target.'cfg(unix)'.dependencies.a = \"1\"",
        "[target]",
        "build = \"build.rs\"",
        "[lib]\nname = \"a\"\npath = \"other.rs\"",
    ] {
        assert_eq!(manifest(text).len(), 1, "{text}");
    }
    let plain = "[build-dependencies]\n[dependencies]\nbuilder = \"1\"\na = { path = \"../a\" }";
    assert_eq!(manifest(plain).len(), 0);
    // A module for tests is told apart from any other.
    let read = strict("lib.rs").read(
        "#[cfg(test)]\nmod a;\npub mod b;\nmod c;\npub(super) mod d;\npub(in crate::x) mod e;",
    );
    assert_eq!(read.modules, ["b", "c", "d", "e"]);
    assert_eq!(read.for_tests, ["a"]);
}

/// What stands beside the source files, tried on a small crate on the disk.
#[test]
fn a_crate_hides_nothing_beside_its_modules() {
    let root =
        std::env::temp_dir().join(std::format!("moonblokz-conditions-{}", std::process::id()));
    fs::create_dir_all(root.join("src/a/tests")).expect("a folder");
    fs::create_dir_all(root.join(".cargo")).expect("a folder");
    let write = |name: &str, text: &str| fs::write(root.join(name), text).expect("a file");
    let mut seen = Vec::new();
    write("Cargo.toml", "[package]\n");
    write(".cargo/config.toml", &SETTINGS.join("\n"));
    write("src/lib.rs", "pub(crate) mod a;\n");
    write("src/a.rs", "#[cfg(test)]\nmod tests;\n");
    write("src/a/tests/mod.rs", "mod b;\n#[cfg(unix)]\nfn c() {}\n");
    write("src/a/tests/b.rs", "");
    seen.push(read_crate(&root, false).len());
    write(
        "src/a.rs",
        "#[cfg(test)]\nmod tests;\n#[cfg(unix)]\nfn b() {}\n",
    );
    seen.push(read_crate(&root, false).len());
    write("src/other.rs", "");
    seen.push(read_crate(&root, false).len());
    write("build.rs", "");
    seen.push(read_crate(&root, false).len());
    write("Cargo.toml", "[target.a]\n");
    seen.push(read_crate(&root, false).len());
    write(".cargo/config", "[build]\n");
    seen.push(read_crate(&root, false).len());
    for file in [
        "src/lib.rs",
        "src/a.rs",
        "src/a/tests/mod.rs",
        "src/a/tests/b.rs",
        "src/other.rs",
        "build.rs",
        "Cargo.toml",
        ".cargo/config",
        ".cargo/config.toml",
    ] {
        fs::remove_file(root.join(file)).expect("the file");
    }
    for folder in ["src/a/tests", "src/a", "src", ".cargo", ""] {
        fs::remove_dir(root.join(folder)).expect("the empty folder");
    }
    assert_eq!(seen, [0, 1, 2, 3, 4, 5]);
}
