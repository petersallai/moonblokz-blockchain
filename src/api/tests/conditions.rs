//! No conditional compilation outside a fixed list (FR62, DEC-634, DEC-663):
//! what runs in the tests and in the simulator is the source that ships on the
//! device. The test reads the crates that decide what the chain is. It checks
//! where a condition stands, not what the code under it does.
//!
//! It reads the text, which `rustfmt` keeps in one form: an attribute in the
//! first column stands before an item, one indented by four columns before a
//! method, and one deeper inside a function.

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
fn is_test(condition: &str) -> bool {
    ["test", "any(test,feature=\"test-oracle\")"].contains(&condition)
        || condition.starts_with("all(test,")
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
    rest.is_empty()
}

struct Source<'a> {
    /// The path below the crate's `src`.
    name: &'a str,
    tiered: bool,
}

impl Source<'_> {
    /// The conditions outside the list, and the modules in files of their own
    /// that are not for tests only.
    fn read(&self, text: &str) -> (Vec<String>, Vec<String>) {
        let (mut found, mut modules) = (Vec::new(), Vec::new());
        // Without comments; every line keeps its place.
        let lines: Vec<&str> = text
            .lines()
            .map(|line| line.split("//").next().unwrap_or("").trim_end())
            .collect();
        // The end of a module or of an item that is for tests only.
        let mut skip = 0;
        for (at, line) in lines.iter().enumerate() {
            if at < skip {
                continue;
            }
            let mut bad = |what: &str| {
                found.push(std::format!(
                    "{}:{}: {what}: {}",
                    self.name,
                    at + 1,
                    line.trim()
                ));
            };
            let item = line.trim_start().trim_start_matches("pub ");
            let item = item.trim_start_matches("pub(crate) ");
            if let Some(module) = item
                .strip_prefix("mod ")
                .and_then(|item| item.strip_suffix(';'))
            {
                modules.push(module.into());
            }
            for word in ["cfg_if!", "cfg_select!", "#[path", "include!"] {
                if line.contains(word) {
                    bad("hides a condition or a file");
                }
            }
            let Some((start, kind)) = ["cfg!(", "cfg_attr(", "cfg("]
                .iter()
                .find_map(|kind| Some((find_word(line, kind)?, *kind)))
            else {
                continue;
            };
            let rest = lines[at..].join("\n");
            let (condition, after) = condition(&rest[start + kind.len() - 1..]);
            let on = |feature: &str| {
                let on = std::format!("feature=\"{feature}\"");
                condition == on || condition == std::format!("not({on})")
            };
            if kind != "cfg_attr("
                && ((self.name == "logging.rs" && on("logging"))
                    || (self.tiered && is_tier(&condition)))
            {
                continue;
            }
            if kind == "cfg_attr(" {
                let derives = condition
                    .split_once(",derive(")
                    .is_some_and(|(when, _)| is_test(when));
                if !(derives || condition == "not(test),allow(dead_code)") {
                    bad("an attribute");
                }
                continue;
            }
            if kind == "cfg!(" || !(is_test(&condition) || on("introspection")) {
                bad("a condition");
                continue;
            }
            // What the attribute stands before, without further attributes.
            let mut next = after.trim_start_matches(']').trim_start();
            while next.starts_with("#[") {
                next = next.split_once(']').map_or("", |(_, next)| next);
                next = next.trim_start();
            }
            let bare = next.trim_start_matches("pub(crate) ");
            let bare = bare.trim_start_matches("pub(super) ");
            let bare = bare.trim_start_matches("pub ");
            let allowed = match line.len() - line.trim_start().len() {
                0 => true,
                4 if bare.starts_with("fn ") || bare.starts_with("const fn ") => true,
                _ => {
                    is_test(&condition)
                        && (next.starts_with(COUNTS)
                            || NAMED
                                .iter()
                                .any(|(file, start)| self.name == *file && next.starts_with(start)))
                }
            };
            if !allowed {
                bad("inside a function");
            }
            // A test module: its content, or the line that names its file.
            if is_test(&condition) && bare.starts_with("mod ") {
                let head = bare.split(['{', ';']).next().unwrap_or("");
                let named = (at..lines.len()).find(|&i| lines[i].contains(head));
                let named = named.expect("the module's line");
                skip = if lines[named].ends_with(';') {
                    named + 1
                } else {
                    let end = (named..lines.len()).find(|&i| lines[i] == "}");
                    end.expect("the module's end") + 1
                };
            }
        }
        (found, modules)
    }
}

/// Where `word` starts in `line`, as a word of its own.
fn find_word(line: &str, word: &str) -> Option<usize> {
    line.match_indices(word)
        .map(|(at, _)| at)
        .find(|&at| !line[..at].ends_with(|c: char| c.is_alphanumeric() || c == '_'))
}

/// What `Cargo.toml` can do in the place of a condition.
fn manifest(text: &str) -> Vec<&str> {
    text.lines()
        .map(str::trim)
        .filter(|line| line.starts_with("[target.") || line.starts_with("build"))
        .filter(|line| !line.starts_with("build-dependencies"))
        .collect()
}

/// Reads a crate from its `lib.rs` along its modules; the files read.
fn read_crate(root: &Path, tiered: bool, found: &mut Vec<String>) -> usize {
    let src = root.join("src");
    let mut files = 0;
    let mut open: Vec<PathBuf> = std::vec![src.join("lib.rs")];
    while let Some(path) = open.pop() {
        files += 1;
        let text = fs::read_to_string(&path).expect("a source file");
        let name = path.strip_prefix(&src).expect("below src");
        let name = name.to_str().expect("a plain name");
        let (bad, modules) = Source { name, tiered }.read(&text);
        found.extend(
            bad.iter()
                .map(|bad| std::format!("{}: {bad}", root.display())),
        );
        // `lib.rs` and `mod.rs` name files beside them, others below them.
        let beside = name.ends_with("lib.rs") || name.ends_with("mod.rs");
        let place = if beside {
            path.parent().expect("a folder").to_path_buf()
        } else {
            path.with_extension("")
        };
        for module in modules {
            let file = place.join(&module).with_extension("rs");
            open.push(if file.exists() {
                file
            } else {
                place.join(module).join("mod.rs")
            });
        }
    }
    files
}

#[test]
fn nothing_is_compiled_conditionally_outside_the_list() {
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR")).parent();
    let workspace = workspace.expect("the linked crates lie side by side");
    let mut found = Vec::new();
    for name in STRICT.iter().chain(&TIERED) {
        let root = workspace.join(name);
        let files = read_crate(&root, TIERED.contains(name), &mut found);
        // The modules are followed: the largest crate alone has forty files.
        assert!(files >= if *name == STRICT[0] { 40 } else { 1 }, "{name}");
        let cargo = fs::read_to_string(root.join("Cargo.toml")).expect("a manifest");
        found.extend(manifest(&cargo).iter().map(|&line| line.into()));
        if root.join("build.rs").exists() {
            found.push(std::format!("{name}: a build script"));
        }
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
    let found = |source: Source, text: &str| source.read(text).0.len();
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
    // The two named places stand for themselves and for no other file.
    for (file, start) in NAMED {
        let text = std::format!("        #[cfg(test)]\n        {start}");
        assert_eq!(found(strict(file), &text), 0);
        assert_eq!(found(strict("x.rs"), &text), 1);
    }
    for text in [
        "#[cfg(feature = \"introspection\")]\npub fn a() {}",
        "    #[cfg(any(test, feature = \"test-oracle\"))]\n    pub fn new() -> Self {",
        "#[cfg_attr(any(test, feature = \"test-oracle\"), derive(PartialEq, Eq))]",
        "#[cfg_attr(not(test), allow(dead_code))]\nfn a() {}",
        "        #[cfg(test)]\n        crate::approval::test_seams::count(&A);",
        "#[cfg(test)]\nmod tests {\n    #[cfg(unix)]\n    fn a() {}\n}",
        "// #[cfg(unix)]\nfn a() {}",
        "fn a(cfg: u8) { use_cfg(cfg) }",
    ] {
        assert_eq!(found(strict("x.rs"), text), 0, "{text}");
    }
    assert_eq!(manifest("[target.'cfg(unix)'.dependencies]").len(), 1);
    assert_eq!(manifest("build = \"build.rs\"").len(), 1);
    assert_eq!(manifest("[dependencies]\n[features]").len(), 0);
    // A module for tests is not followed, any other is.
    let modules = |text| strict("lib.rs").read(text).1;
    assert_eq!(
        modules("#[cfg(test)]\nmod a;\npub mod b;\nmod c;"),
        ["b", "c"]
    );
}
