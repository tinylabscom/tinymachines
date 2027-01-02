use std::cell::RefCell;

use super::*;

const INDEX: &str = "P:app\nV:2-r0\nD:libx>=1 so:libc.so.1 !old\np:cmd:app=2-r0\n\n\
                     P:libx\nV:1-r3\nD:so:libc.so.1 so:libgpl.so.2\n\n\
                     P:gpl\nV:9-r0\nD:more\np:so:libgpl.so.2=2.0\n\n\
                     P:libc\nV:1.2-r0\np:so:libc.so.1=1\n\n\
                     P:one\nV:1-r0\np:either\n\nP:two\nV:1-r0\np:either\n";

fn names(names: &[&str]) -> Vec<String> {
    names.iter().map(ToString::to_string).collect()
}

#[test]
fn a_package_brings_what_it_needs_but_not_what_is_excluded() {
    let index = parse_index(INDEX);
    let chosen = resolve(&index, &names(&["app"]), &names(&["gpl"])).unwrap();
    assert_eq!(
        chosen.into_iter().collect::<Vec<_>>(),
        ["app-2-r0.apk", "libc-1.2-r0.apk", "libx-1-r3.apk"]
    );
}

#[test]
fn a_package_that_is_missing_ambiguous_or_excluded_for_nothing_is_refused() {
    let index = parse_index(INDEX);
    for (wanted, exclude, part) in [
        (&["nope"][..], &[][..], "no package provides nope"),
        (&["either"], &[], "one, two"),
        (&["libc"], &["gpl"], "excluded package gpl"),
        // Needed only by a package that is itself left out.
        (&["gpl"], &[], "no package provides more"),
    ] {
        let error = resolve(&index, &names(wanted), &names(exclude)).unwrap_err();
        assert!(error.to_string().contains(part), "{error}");
    }
}

#[test]
fn a_recipe_decides_between_packages_that_provide_the_same() {
    let index = parse_index(&format!("P:sh-app\nV:1-r0\nD:either\n\n{INDEX}"));
    for (wanted, exclude, chosen) in [
        (
            &["sh-app", "two"][..],
            &[][..],
            &["sh-app-1-r0.apk", "two-1-r0.apk"][..],
        ),
        (&["sh-app"], &["two"], &["one-1-r0.apk", "sh-app-1-r0.apk"]),
        (&["sh-app"], &["one", "two"], &["sh-app-1-r0.apk"]),
    ] {
        let found = resolve(&index, &names(wanted), &names(exclude)).unwrap();
        assert_eq!(found.into_iter().collect::<Vec<_>>(), chosen);
    }
    let error = resolve(&index, &names(&["sh-app", "one", "two"]), &[]).unwrap_err();
    assert!(error.to_string().contains("one, two"), "{error}");
}

#[test]
fn a_removal_names_whole_path_parts() {
    for (pattern, path, is) in [
        ("usr/lib", "/usr/lib", true),
        ("usr/lib", "/usr/lib/a/b", true),
        ("usr/lib", "/usr/lib64", false),
        ("usr/lib/x", "/usr/lib", false),
        ("a/*.so", "/a/b.so", true),
        ("a/*.so", "/a/b/c.so", false),
        ("a/r.*.so", "/a/r.cpython.so", true),
        ("a/l.so.*", "/a/l.so", false),
        ("*", "/é", true),
    ] {
        assert_eq!(is_in(pattern, path), is, "{pattern} {path}");
    }
}

/// A program for no machine, with a loader's name, a note and one segment.
fn program(loader: &str) -> Vec<u8> {
    let mut file = vec![0; 64];
    file[..6].copy_from_slice(b"\x7fELF\x02\x01");
    file[32] = 64;
    file[54] = 56;
    file[56] = 3;
    let name = 64 + 3 * 56;
    for (kind, offset, len, align) in [
        (3u32, name, loader.len() as u64 + 1, 1u64),
        (1, 0, 0x1234, 0x1000),
        (4, 0, 8, 4),
    ] {
        file.extend(kind.to_le_bytes());
        file.extend(4u32.to_le_bytes());
        for field in [offset, offset, offset, len, len, align] {
            file.extend(field.to_le_bytes());
        }
    }
    file.extend(loader.as_bytes());
    file.push(0);
    file
}

#[test]
fn a_program_names_its_new_loader_in_a_segment_of_its_own() {
    let old = program("/lib/old");
    let mut new = old.clone();
    elf::set_interpreter(&mut new, "/software/tool/lib/new").unwrap();
    assert_eq!(elf::interpreter(&new), Some(&b"/software/tool/lib/new"[..]));
    // The note's header now loads the name past the last segment, at an address
    // that agrees with its offset within a page.
    let note = &new[64 + 2 * 56..64 + 3 * 56];
    let field = |at: usize| u64::from_le_bytes(note[at..at + 8].try_into().unwrap());
    assert_eq!(note[0], 1);
    assert_eq!(field(8), old.len() as u64);
    assert!(field(16) >= 0x2000);
    assert_eq!(field(16) % 0x1000, field(8) % 0x1000);
    assert_eq!(new[..64], old[..64]);
    assert_eq!(new[64 + 56..64 + 2 * 56], old[64 + 56..64 + 2 * 56]);
    assert_eq!(new[64 + 3 * 56..old.len()], old[64 + 3 * 56..]);
}

#[test]
fn what_is_not_a_movable_program_is_refused() {
    let whole = program("/lib/old");
    for len in 0..64 + 3 * 56 {
        assert!(elf::set_interpreter(&mut whole[..len].to_vec(), "/new").is_err());
    }
    let mut no_note = whole.clone();
    no_note[64 + 2 * 56] = 9;
    assert!(elf::set_interpreter(&mut no_note, "/new").is_err());
    let mut bad_align = whole;
    bad_align[64 + 56 + 48] = 3;
    assert!(elf::set_interpreter(&mut bad_align, "/new").is_err());
}

/// A recipe in a directory of its own, and a stand-in for Alpine and the mirror.
struct Bench {
    dir: Scratch,
    files: RefCell<BTreeMap<String, Vec<u8>>>,
}

const MAIN: &str = "https://dl-cdn.alpinelinux.org/alpine/v3.25/main";
const RECIPE: &str = "name = 'tool'\nversion = '1'\npublisher = 'me'\nalpine = '3.25'\n\
                      packages = ['tool']\nmirror = 'https://mirror/kept/'\n\
                      remove = ['usr/share']\nlicenses = ['texts/MIT']\n";

/// An uncompressed tar member, stored in gzip without compression.
fn package(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut tar = Vec::new();
    for (name, body) in files {
        let mut header = [0u8; 512];
        header[..name.len()].copy_from_slice(name.as_bytes());
        header[100..107].copy_from_slice(b"0000755");
        header[108..115].copy_from_slice(b"0000000");
        header[116..123].copy_from_slice(b"0000000");
        header[124..135].copy_from_slice(format!("{:011o}", body.len()).as_bytes());
        header[136..147].copy_from_slice(b"00000000000");
        header[148..156].fill(b' ');
        header[156] = b'0';
        header[257..265].copy_from_slice(b"ustar\x0000");
        let sum: u32 = header.iter().map(|&byte| u32::from(byte)).sum();
        header[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
        tar.extend(header);
        tar.extend(*body);
        tar.resize(tar.len().next_multiple_of(512), 0);
    }
    tar.resize(tar.len() + 1024, 0);
    let mut gzip = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 255];
    let mut blocks = tar.chunks(0xffff).peekable();
    while let Some(block) = blocks.next() {
        gzip.push(u8::from(blocks.peek().is_none()));
        let len = block.len() as u16;
        gzip.extend(len.to_le_bytes());
        gzip.extend((!len).to_le_bytes());
        gzip.extend(block);
    }
    let crc = !tar.iter().fold(!0u32, |crc, &byte| {
        (0..8).fold(crc ^ u32::from(byte), |crc, _| {
            (crc >> 1) ^ (0xedb8_8320 & (crc & 1).wrapping_neg())
        })
    });
    gzip.extend(crc.to_le_bytes());
    gzip.extend((tar.len() as u32).to_le_bytes());
    gzip
}

impl Bench {
    fn new() -> Self {
        let dir =
            Scratch(std::env::temp_dir().join(format!("tm-recipe-{:032x}", random().unwrap())));
        fs::create_dir_all(dir.0.join("texts")).unwrap();
        fs::write(dir.0.join("texts/MIT"), "do as you like").unwrap();
        let bench = Self {
            dir,
            files: RefCell::default(),
        };
        bench.recipe(RECIPE);
        bench.publish("1-r0", b"old tool");
        bench
    }

    fn recipe(&self, text: &str) {
        fs::write(self.dir.0.join("tool.toml"), text).unwrap();
    }

    fn publish(&self, version: &str, body: &[u8]) {
        let index = format!("P:tool\nV:{version}\nD:musl\n\nP:musl\nV:1-r0\n");
        for arch in GuestArch::ALL {
            let program = program(&format!("/lib/ld-musl-{arch}.so.1"));
            let loader = format!("lib/ld-musl-{arch}.so.1");
            let mut files = self.files.borrow_mut();
            let mut put = |name: &str, bytes| files.insert(format!("{MAIN}/{arch}/{name}"), bytes);
            put(
                "APKINDEX.tar.gz",
                package(&[("APKINDEX", index.as_bytes())]),
            );
            put("musl-1-r0.apk", package(&[(&loader, b"loader")]));
            put(
                &format!("tool-{version}.apk"),
                package(&[
                    (".PKGINFO", b"pkgname = tool"),
                    ("usr/bin/tool", &program),
                    ("usr/bin/data", body),
                    ("usr/share/doc", b"long"),
                ]),
            );
        }
    }

    fn build(&self, usage: LockUse) -> io::Result<Vec<Vec<u8>>> {
        let recipe = Recipe::load(&self.dir.0.join("tool.toml"))?;
        let built =
            recipe.disks_from(usage, &|url, _, out| match self.files.borrow().get(url) {
                Some(bytes) => out.write_all(bytes),
                None => Err(invalid(format!("no {url}"))),
            })?;
        built.disks.iter().map(|(_, disk)| fs::read(disk)).collect()
    }

    fn lock(&self) -> Option<String> {
        fs::read_to_string(self.dir.0.join("tool.lock")).ok()
    }

    fn refused(&self, usage: LockUse, part: &str) {
        let before = self.lock();
        let error = self.build(usage).unwrap_err().to_string();
        assert!(error.contains(part), "{error}");
        assert_eq!(self.lock(), before);
    }
}

fn holds(disk: &[u8], text: &[u8]) -> bool {
    disk.windows(text.len()).any(|part| part == text)
}

#[test]
fn the_first_build_writes_a_lock_that_later_ones_keep_to() {
    let bench = Bench::new();
    bench.refused(LockUse::Check, "tool.lock");
    let first = bench.build(LockUse::Keep).unwrap();
    let lock = bench.lock().unwrap();
    for (disk, arch) in first.iter().zip(GuestArch::ALL) {
        for text in [
            "old tool",
            "do as you like",
            "/software/tool/lib:/software/tool/usr/lib",
            &format!("/software/tool/lib/ld-musl-{arch}.so.1\0"),
        ] {
            assert!(holds(disk, text.as_bytes()), "{text}");
        }
        for text in ["PKGINFO", "share"] {
            assert!(!holds(disk, text.as_bytes()), "{text}");
        }
    }
    // A newer package is not taken until asked for.
    bench.publish("2-r0", b"new tool");
    assert_eq!(bench.build(LockUse::Keep).unwrap(), first);
    assert_eq!(bench.build(LockUse::Check).unwrap(), first);
    assert_eq!(bench.lock().unwrap(), lock);
    let second = bench.build(LockUse::Update).unwrap();
    assert!(holds(&second[0], b"new tool"));
    assert!(bench.lock().unwrap().contains("tool-2-r0.apk"));
    assert_eq!(bench.build(LockUse::Check).unwrap(), second);
}

#[test]
fn a_changed_package_or_recipe_is_refused_until_the_lock_is_renewed() {
    let bench = Bench::new();
    bench.build(LockUse::Keep).unwrap();
    bench.recipe(&RECIPE.replace("['tool']", "['tool', 'musl']"));
    bench.refused(LockUse::Keep, "--update");
    bench.recipe(&RECIPE.replace("remove = ['usr/share']", ""));
    bench.refused(LockUse::Check, "--update");
    bench.recipe(&RECIPE.replace("usr/share", "usr/shore"));
    bench.refused(LockUse::Keep, "usr/shore");
    bench.recipe(RECIPE);
    bench.publish("1-r0", b"bad tool");
    bench.refused(LockUse::Keep, "does not match the lock");
}

#[test]
fn a_deleted_package_comes_from_the_mirror_and_must_still_match() {
    let bench = Bench::new();
    let first = bench.build(LockUse::Keep).unwrap();
    let lock: Lock = toml::from_str(&bench.lock().unwrap()).unwrap();
    let name = format!("{MAIN}/aarch64/tool-1-r0.apk");
    let kept = bench.files.borrow_mut().remove(&name).unwrap();
    bench.refused(LockUse::Keep, "from the mirror");
    let mirrored = format!(
        "https://mirror/kept/{}",
        lock.aarch64.packages["tool-1-r0.apk"]
    );
    bench.files.borrow_mut().insert(mirrored.clone(), kept);
    assert_eq!(bench.build(LockUse::Keep).unwrap(), first);
    bench.files.borrow_mut().insert(mirrored, package(&[]));
    bench.refused(LockUse::Keep, "does not match the lock");
}

#[test]
fn an_excluded_loader_is_on_neither_the_disk_nor_its_lock() {
    let bench = Bench::new();
    bench.recipe(&format!("{RECIPE}exclude = ['musl']\n"));
    let disks = bench.build(LockUse::Keep).unwrap();
    assert!(holds(&disks[0], b"old tool"));
    assert!(!holds(&disks[0], b"/software/tool/usr/lib"));
    let lock = bench.lock().unwrap();
    assert!(lock.contains("!musl") && !lock.contains("musl-1-r0.apk"));
}

#[test]
fn a_deleted_package_with_no_mirror_is_refused() {
    let bench = Bench::new();
    bench.recipe(&RECIPE.replace("mirror = 'https://mirror/kept/'\n", ""));
    bench.build(LockUse::Keep).unwrap();
    let name = format!("{MAIN}/x86_64/tool-1-r0.apk");
    bench.files.borrow_mut().remove(&name).unwrap();
    bench.refused(LockUse::Keep, &format!("no {name}"));
}

#[test]
fn a_recipe_with_a_mistake_is_refused() {
    let bench = Bench::new();
    for (from, to) in [
        ("remove", "removes"),
        ("3.25", "edge"),
        ("3.25", "3.25/../x"),
        ("name = 'tool'", "name = '../x'"),
    ] {
        bench.recipe(&RECIPE.replace(from, to));
        bench.refused(LockUse::Keep, "tool.toml");
    }
}

#[test]
fn a_recipe_takes_from_community_only_if_it_says_so() {
    let bench = Bench::new();
    for arch in GuestArch::ALL {
        let mut files = bench.files.borrow_mut();
        let community = MAIN.replace("/main", "/community");
        files.insert(
            format!("{community}/{arch}/APKINDEX.tar.gz"),
            package(&[("APKINDEX", b"P:extra\nV:1-r0\nD:tool\n")]),
        );
        files.insert(
            format!("{community}/{arch}/extra-1-r0.apk"),
            package(&[("usr/bin/extra", b"from community")]),
        );
    }
    let wants = RECIPE.replace("['tool']", "['extra']");
    bench.recipe(&wants);
    bench.refused(LockUse::Keep, "no package provides extra");
    bench.recipe(&format!("community = true\n{wants}"));
    let first = bench.build(LockUse::Keep).unwrap();
    assert!(holds(&first[0], b"from community") && holds(&first[0], b"old tool"));
    let lock = bench.lock().unwrap();
    assert!(lock.contains("\"community/extra-1-r0.apk\""), "{lock}");
    assert!(lock.contains("\"tool-1-r0.apk\""), "{lock}");
    assert_eq!(bench.build(LockUse::Check).unwrap(), first);
    // The lock belongs to a recipe that reads community.
    bench.recipe(&wants);
    bench.refused(LockUse::Check, "--update");
}

#[test]
fn a_note_before_the_loaded_segments_moves_after_them() {
    // As Go links a program.
    let mut old = program("/lib/old");
    let (note, load) = (64 + 2 * 56, 64 + 56);
    old[load..note + 56].rotate_left(56);
    let mut new = old.clone();
    elf::set_interpreter(&mut new, "/software/tool/lib/new").unwrap();
    assert_eq!(elf::interpreter(&new), Some(&b"/software/tool/lib/new"[..]));
    // The segment that was loaded is first still, and the name's comes after it.
    assert_eq!(new[load..load + 56], old[note..note + 56]);
    assert_eq!(new[note], 1);
}

#[test]
fn a_license_from_outside_the_recipes_folder_is_refused() {
    let bench = Bench::new();
    let secret = Scratch(bench.dir.0.with_extension("secret"));
    fs::create_dir(&secret.0).unwrap();
    let key = secret.0.join("key");
    fs::write(&key, "private").unwrap();
    std::os::unix::fs::symlink(&key, bench.dir.0.join("texts/link")).unwrap();
    let up = format!("../{}/key", secret.0.file_name().unwrap().to_str().unwrap());
    for license in [key.to_str().unwrap(), &up, "texts/link"] {
        bench.recipe(&RECIPE.replace("texts/MIT", license));
        bench.refused(LockUse::Keep, "outside the recipe's folder");
    }
}

const SOURCES: &str = "[[source]]\ninto = '/vendor'\n\
    aarch64 = 'https://vendor/arm.tgz'\nx86_64 = 'https://vendor/x86.tgz'\n";

impl Bench {
    /// Serve both tarballs, holding a program that names the usual loader.
    fn vendor(&self, body: &[u8]) {
        for (file, arch) in ["arm", "x86"].into_iter().zip(GuestArch::ALL) {
            let mut program = program(&format!("/lib/ld-musl-{arch}.so.1"));
            program.extend(body);
            self.files.borrow_mut().insert(
                format!("https://vendor/{file}.tgz"),
                package(&[("package/tool", &program)]),
            );
        }
    }
}

#[test]
fn a_tarball_is_added_unchanged_and_pinned() {
    let bench = Bench::new();
    bench.vendor(b"vendor build");
    let without = bench.build(LockUse::Keep).unwrap();
    assert!(!holds(&without[0], b"vendor build"));

    bench.recipe(&format!("{RECIPE}{SOURCES}"));
    bench.refused(LockUse::Keep, "--update");
    let first = bench.build(LockUse::Update).unwrap();
    for (disk, arch) in first.iter().zip(GuestArch::ALL) {
        let mut program = program(&format!("/lib/ld-musl-{arch}.so.1"));
        program.extend(b"vendor build");
        // Byte for byte: it still names the loader it was built with.
        assert!(holds(disk, &program));
    }
    let lock: Lock = toml::from_str(&bench.lock().unwrap()).unwrap();
    assert_eq!(lock.aarch64.sources.len(), 1);
    assert!(lock.x86_64.sources.contains_key("https://vendor/x86.tgz"));
    assert_eq!(bench.build(LockUse::Check).unwrap(), first);

    bench.vendor(b"other build");
    bench.refused(LockUse::Keep, "does not match the lock");
}

#[test]
fn a_tarball_never_comes_from_the_mirror() {
    let bench = Bench::new();
    bench.vendor(b"vendor build");
    bench.recipe(&format!("{RECIPE}{SOURCES}"));
    bench.build(LockUse::Keep).unwrap();
    let kept = bench
        .files
        .borrow_mut()
        .remove("https://vendor/arm.tgz")
        .unwrap();
    let lock: Lock = toml::from_str(&bench.lock().unwrap()).unwrap();
    let digest = &lock.aarch64.sources["https://vendor/arm.tgz"];
    bench
        .files
        .borrow_mut()
        .insert(format!("https://mirror/kept/{digest}"), kept);
    bench.refused(LockUse::Keep, "no https://vendor/arm.tgz");
}

#[test]
fn a_tarball_replaces_nothing_and_stays_inside_the_disk() {
    let bench = Bench::new();
    bench.vendor(b"vendor build");
    bench.files.borrow_mut().insert(
        "https://vendor/arm.tgz".into(),
        package(&[("bin/tool", b"replacement")]),
    );
    bench.recipe(&format!("{RECIPE}{}", SOURCES.replace("/vendor'", "/usr'")));
    bench.refused(LockUse::Keep, "/usr/bin/tool");
    for (from, to) in [
        ("'/vendor'", "'vendor'"),
        ("'/vendor'", "'/vendor/..'"),
        ("'/vendor'", "'/'"),
        ("'/vendor'", "'/a\"b'"),
        ("https://vendor/arm.tgz", "http://vendor/arm.tgz"),
        ("https://vendor/arm.tgz", "https://vendor/a\"b"),
    ] {
        bench.recipe(&format!("{RECIPE}{}", SOURCES.replace(from, to)));
        bench.refused(LockUse::Keep, "tool.toml");
    }
}

#[test]
fn only_a_disk_without_tarballs_may_be_published() {
    let bench = Bench::new();
    let recipe = || Recipe::load(&bench.dir.0.join("tool.toml")).unwrap();
    assert!(recipe().publishes_disk());
    bench.recipe(&format!("{RECIPE}{SOURCES}"));
    assert!(!recipe().publishes_disk());
}

#[test]
fn a_prefix_is_the_pack_without_its_disk() {
    let bench = Bench::new();
    let (pack, disk) = (bench.dir.0.join("pack"), bench.dir.0.join("disk"));
    fs::write(&pack, b"signaturedisk").unwrap();
    fs::write(&disk, b"disk").unwrap();
    let mut prefix = Vec::new();
    write_prefix(&pack, &disk, &mut prefix).unwrap();
    assert_eq!(prefix, b"signature");
    // Nothing is written unless the pack really ends with that disk.
    for other in [&b"dusk"[..], b"longer than the whole pack"] {
        fs::write(&disk, other).unwrap();
        let mut prefix = Vec::new();
        assert!(write_prefix(&pack, &disk, &mut prefix).is_err());
        assert!(prefix.is_empty());
    }
}
