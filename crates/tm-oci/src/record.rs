//! The launch record the guest reads to start an image's program, built from
//! the image configuration. The format is in `tools/boot-bundle/guest-init.c`.

use std::collections::BTreeSet;

use serde::Deserialize;

use crate::{Error, Tree};

/// Longest configuration parsed. It also lists the image's build history.
const MAX_CONFIG: usize = 1 << 20;
/// Linux refuses to start a program with a string of this length, its NUL
/// included. A configuration of [`MAX_CONFIG`] stays within its limit on them all,
/// 2 MiB, and so within the guest's on a record.
const MAX_STRING: usize = 128 * 1024;
const DEFAULT_PATH: &str = "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

#[derive(Deserialize)]
struct Document {
    config: Option<Config>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "PascalCase")]
struct Config {
    user: Option<String>,
    env: Option<Vec<String>>,
    entrypoint: Option<Vec<String>>,
    cmd: Option<Vec<String>>,
    working_dir: Option<String>,
}

/// What to run, as `TMIMAGE1` bytes, from the image configuration blob
/// `config`. User and group names are looked up in `tree`, after its last layer,
/// and the working directory is made there if it is missing.
pub fn launch_record(config: &[u8], tree: &mut Tree) -> Result<Vec<u8>, Error> {
    if config.len() > MAX_CONFIG {
        return Err(Error::BadConfig("over 1 MiB"));
    }
    let config = serde_json::from_slice::<Document>(config)
        .map_err(|_| Error::BadConfig("not the JSON of an image configuration"))?
        .config
        .unwrap_or_default();
    let mut argv = config.entrypoint.unwrap_or_default();
    // `[""]` is how an image drops its base's entrypoint.
    if argv == [""] {
        argv.clear();
    }
    argv.extend(config.cmd.unwrap_or_default());
    let mut env = last_of_each(config.env.unwrap_or_default());
    let cwd = match config.working_dir {
        Some(dir) if !dir.is_empty() => dir,
        _ => "/".to_owned(),
    };
    if argv.first().is_none_or(String::is_empty) {
        return Err(Error::BadConfig("no command to run"));
    }
    let (uid, gid, home) = user(config.user.as_deref().unwrap_or_default(), tree);
    let (uid, gid) = uid
        .zip(gid)
        // The guest refuses -1, which would leave it root.
        .filter(|&(uid, gid)| uid != u32::MAX && gid != u32::MAX)
        .ok_or(Error::BadConfig("a user or group the image does not have"))?;
    for (key, default) in [
        ("PATH=", DEFAULT_PATH.to_owned()),
        ("HOME=", format!("HOME={home}")),
    ] {
        if !env.iter().any(|variable| variable.starts_with(key)) {
            env.push(default);
        }
    }
    let count = |strings: &[String]| {
        u16::try_from(strings.len())
            .map(u16::to_be_bytes)
            .map_err(|_| Error::BadConfig("too many arguments or variables"))
    };
    let counts = [count(&argv)?, count(&env)?];
    if !cwd.starts_with('/') || cwd.contains('\0') {
        return Err(Error::BadConfig(
            "a working directory that is not an absolute path",
        ));
    }
    let cwd = tree.make_dir(&cwd)?;

    let mut record = b"TMIMAGE1".to_vec();
    record.extend(uid.to_be_bytes());
    record.extend(gid.to_be_bytes());
    record.extend(counts.as_flattened());
    for text in std::iter::once(&cwd).chain(&argv).chain(&env) {
        if text.contains('\0') {
            return Err(Error::BadConfig("a NUL in a string"));
        }
        if text.len() >= MAX_STRING {
            return Err(Error::BadConfig(
                "an argument or variable of 128 KiB or more",
            ));
        }
        record.extend(text.as_bytes());
        record.push(0);
    }
    Ok(record)
}

/// Each variable's last value only: the guest's `getenv` would take the first.
fn last_of_each(env: Vec<String>) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut kept: Vec<String> = env
        .into_iter()
        .rev()
        .filter(|variable| {
            let key = variable.split_once('=').map_or(&**variable, |(key, _)| key);
            seen.insert(key.to_owned())
        })
        .collect();
    kept.reverse();
    kept
}

/// The uid, gid and home directory for `uid`, `uid:gid`, `name` or
/// `name:group`; an id the image does not give is `None`. An empty user is uid 0
/// and an empty group the user's own: the one its `/etc/passwd` line names for a
/// name or number, else root's.
fn user(spec: &str, tree: &Tree) -> (Option<u32>, Option<u32>, String) {
    let (name, group) = spec.split_once(':').unwrap_or((spec, ""));
    // `name:password:uid:gid:comment:home:shell`
    let passwd = table(tree, "/etc/passwd");
    let field = |line: &[&str], at: usize| line.get(at).copied().and_then(number);
    let by_uid = |uid: u32| {
        passwd
            .lines()
            .map(|line| line.split(':').collect::<Vec<_>>())
            .find(|line| field(line, 2) == Some(uid))
    };
    let (uid, primary, line) = if name.is_empty() {
        (Some(0), Some(0), by_uid(0))
    } else if let Some(uid) = number(name) {
        let line = by_uid(uid);
        let primary = line.as_ref().and_then(|line| field(line, 3));
        (Some(uid), primary.or(Some(0)), line)
    } else {
        let line = named(&passwd, name);
        let id = |at| line.as_ref().and_then(|line| field(line, at));
        (id(2), id(3), line)
    };
    let gid = if group.is_empty() {
        primary
    } else {
        number(group)
            .or_else(|| named(&table(tree, "/etc/group"), group).and_then(|line| field(&line, 2)))
    };
    let home = line
        .and_then(|line| line.get(5).copied())
        .filter(|home| !home.is_empty() && !home.contains('\0'))
        .unwrap_or("/");
    (uid, gid, home.to_owned())
}

/// The image's file at `path`; empty if it is missing, unreadable or over what
/// [`Tree::read`] loads.
fn table(tree: &Tree, path: &str) -> String {
    let bytes = tree.read(path).ok().flatten().unwrap_or_default();
    String::from_utf8_lossy(&bytes).into_owned()
}

/// The fields of the first line for `name`, which is not empty.
fn named<'a>(table: &'a str, name: &str) -> Option<Vec<&'a str>> {
    table
        .lines()
        .map(|line| line.split(':').collect::<Vec<_>>())
        .find(|line| !name.is_empty() && line[0] == name)
}

/// An id written in decimal digits and nothing else.
fn number(text: &str) -> Option<u32> {
    text.bytes()
        .all(|byte| byte.is_ascii_digit())
        .then(|| text.parse().ok())
        .flatten()
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU32, Ordering};

    use serde_json::{Value, json};

    use super::launch_record;
    use crate::ext4::Node;
    use crate::ext4::tests::Spool;
    use crate::flatten::tests::Layer;
    use crate::{Error, Tree};

    const PATH: &str = "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
    const PASSWD: &str =
        "root:x:0:0::/root:/bin/sh\nbad:x:-1:0\napp:x:100:101:\u{e9}:/:\nmax:x:4294967295:0\n";
    const HOME: &str = "HOME=/root";
    const GROUP: &str = "root:x:0:\nstaff:x:50:app\n";

    fn record_in(layer: Layer, config: &[u8]) -> Result<Vec<u8>, Error> {
        static SPOOLS: AtomicU32 = AtomicU32::new(0);
        let spool = Spool::new(&format!(
            "record-{}",
            SPOOLS.fetch_add(1, Ordering::Relaxed)
        ));
        let mut tree = Tree::new(&spool.0);
        tree.apply(layer.bytes().as_slice())?;
        launch_record(config, &mut tree)
    }

    fn record(config: Value) -> Result<Vec<u8>, Error> {
        let layer = Layer::new()
            .file("etc/passwd", PASSWD)
            .file("etc/group", GROUP);
        record_in(layer, json!({ "config": config }).to_string().as_bytes())
    }

    /// The strings after argv: the environment.
    fn env_of(record: &[u8]) -> Vec<String> {
        let argc = usize::from(u16::from_be_bytes([record[16], record[17]]));
        record[20..]
            .split(|&byte| byte == 0)
            .skip(1 + argc)
            .filter(|text| !text.is_empty())
            .map(|text| String::from_utf8_lossy(text).into_owned())
            .collect()
    }

    fn expected(uid: u32, gid: u32, cwd: &str, argv: &[&str], env: &[&str]) -> Vec<u8> {
        let mut out = b"TMIMAGE1".to_vec();
        out.extend(uid.to_be_bytes());
        out.extend(gid.to_be_bytes());
        for list in [argv, env] {
            out.extend(u16::try_from(list.len()).expect("count").to_be_bytes());
        }
        for text in [cwd].iter().chain(argv).chain(env) {
            out.extend(text.as_bytes());
            out.push(0);
        }
        out
    }

    fn ids(user: &str) -> Result<(u32, u32), Error> {
        let record = record(json!({ "User": user, "Cmd": ["x"] }))?;
        let id = |at| u32::from_be_bytes(record[at..at + 4].try_into().expect("four bytes"));
        Ok((id(8), id(12)))
    }

    fn refused(result: Result<Vec<u8>, Error>) -> bool {
        matches!(result, Err(Error::BadConfig(_)))
    }

    #[test]
    fn entrypoint_then_cmd() {
        let record = record(json!({
            "Entrypoint": ["/e", "-a"], "Cmd": ["b"], "Env": ["PATH=/x", "A="],
            "WorkingDir": "/srv", "ExposedPorts": {},
        }));
        let want = expected(0, 0, "/srv", &["/e", "-a", "b"], &["PATH=/x", "A=", HOME]);
        assert_eq!(record.expect("record"), want);
    }

    #[test]
    fn the_working_directory_is_made_in_the_image() {
        let run = |layer: Layer, cwd: &str| {
            let spool = Spool::new(&format!("record-cwd-{}", cwd.replace('/', "-")));
            let mut tree = Tree::new(&spool.0);
            tree.apply(layer.bytes().as_slice()).expect("layer");
            let config = json!({ "config": { "Cmd": ["x"], "WorkingDir": cwd } });
            let record = launch_record(config.to_string().as_bytes(), &mut tree)?;
            let cwd = record[20..].split(|&byte| byte == 0).next().expect("cwd");
            let dirs: Vec<(String, u16)> = tree
                .into_nodes()
                .into_iter()
                .filter_map(|node| match node {
                    Node::Dir { path, mode, .. } => Some((path, mode)),
                    _ => None,
                })
                .collect();
            Ok::<_, Error>((String::from_utf8_lossy(cwd).into_owned(), dirs))
        };
        let base = || {
            Layer::new()
                .file("etc/f", "1")
                .symlink("abs", "/new/deep")
                .symlink("up", "../../../etc")
        };
        for (cwd, resolved, made) in [
            ("/", "/", vec![]),
            ("/etc/", "/etc", vec![]),
            ("/a/b", "/a/b", vec!["/a", "/a/b"]),
            // The guest's chdir would need `/none` to be there.
            ("/none/../b", "/b", vec!["/b"]),
            (
                "/abs/x",
                "/new/deep/x",
                vec!["/new", "/new/deep", "/new/deep/x"],
            ),
            ("/abs", "/new/deep", vec!["/new", "/new/deep"]),
            ("/up/w", "/etc/w", vec!["/etc/w"]),
        ] {
            let (got, dirs) = run(base(), cwd).expect(cwd);
            assert_eq!(got, resolved, "{cwd}");
            let mut want = made;
            want.push("/etc");
            want.sort_unstable();
            let want: Vec<_> = want.into_iter().map(|d| (d.to_owned(), 0o755)).collect();
            assert_eq!(dirs, want, "{cwd}");
        }
        for cwd in ["/etc/f", "/etc/f/x"] {
            let got = run(base(), cwd);
            assert!(
                matches!(got, Err(Error::NotADirectory(_))),
                "{cwd}: {got:?}"
            );
        }
        assert!(run(Layer::new().symlink("l", "l"), "/l").is_err());
    }

    #[test]
    fn null_env_and_cmd_parse() {
        let got = record(json!({
            "Entrypoint": ["/e"], "Cmd": null, "Env": null, "User": null, "WorkingDir": "",
        }));
        assert_eq!(
            got.expect("record"),
            expected(0, 0, "/", &["/e"], &[PATH, HOME])
        );
        let got = record(json!({ "Cmd": ["c"] }));
        assert_eq!(
            got.expect("record"),
            expected(0, 0, "/", &["c"], &[PATH, HOME])
        );
    }

    #[test]
    fn named_user_comes_from_the_image_passwd() {
        for (user, want) in [
            ("", (0, 0)),
            ("app", (100, 101)),
            ("app:staff", (100, 50)),
            ("app:7", (100, 7)),
            ("100", (100, 101)),
            ("5", (5, 0)),
            ("5:6", (5, 6)),
            ("5:staff", (5, 50)),
            ("app:", (100, 101)),
            (":5", (0, 5)),
            (":staff", (0, 50)),
        ] {
            assert_eq!(ids(user).expect(user), want, "{user}");
        }
    }

    #[test]
    fn unknown_user_is_refused() {
        for user in [
            "nobody",
            "app:nogroup",
            "bad",
            "max",
            "4294967295",
            "0:4294967295",
            "4294967296",
            "1:2:3",
        ] {
            assert!(matches!(ids(user), Err(Error::BadConfig(_))), "{user}");
        }
    }

    #[test]
    fn a_passwd_symlink_out_of_the_image_reads_nothing_of_the_hosts() {
        let host = Spool::new("record-host");
        let file = host.0.join("passwd");
        std::fs::write(&file, "intruder:x:7:7\n").expect("host file");
        let file = file.to_str().expect("path");
        let up = format!("{}{file}", "../".repeat(32));
        for target in [file, &up] {
            // Too long for the header's link field.
            let layer = Layer::new()
                .pax(&[("linkpath", target.as_bytes())])
                .symlink("etc/passwd", "");
            let config = br#"{"config":{"User":"intruder","Cmd":["x"]}}"#;
            assert!(refused(record_in(layer, config)), "{target}");
        }
    }

    #[test]
    fn no_command_is_refused() {
        for config in [
            json!({}),
            json!(null),
            json!({ "Cmd": [], "Entrypoint": null }),
        ] {
            assert!(refused(record(config.clone())), "{config}");
        }
        assert!(refused(record_in(Layer::new(), b"{}")));
    }

    #[test]
    fn over_the_guest_limits_is_refused() {
        let many = |n| (0..n).map(|at| format!("V{at}=")).collect::<Vec<_>>();
        let most = usize::from(u16::MAX);
        let full = record(json!({ "Cmd": many(most) })).expect("record");
        assert_eq!(full[16..20], [255, 255, 0, 2]);
        assert!(refused(record(json!({ "Cmd": many(most + 1) }))));
        // The added PATH and HOME count too.
        assert!(record(json!({ "Cmd": ["x"], "Env": many(most - 2) })).is_ok());
        assert!(refused(record(
            json!({ "Cmd": ["x"], "Env": many(most - 1) })
        )));
        // Repeats of one key count once.
        assert!(record(json!({ "Cmd": ["x"], "Env": vec!["A="; most + 1] })).is_ok());
        // One string, without its NUL.
        for (len, fits) in [(128 * 1024 - 1, true), (128 * 1024, false)] {
            let long = "a".repeat(len);
            assert_eq!(record(json!({ "Cmd": ["x", long] })).is_ok(), fits);
            assert_eq!(record(json!({ "Cmd": ["x"], "Env": [long] })).is_ok(), fits);
        }
        // The most Linux could be asked for: many empty arguments and short
        // variables, each with a pointer. The whole configuration is under 1 MiB.
        let short: Vec<String> = (0..most - 2).map(|at| format!("{at:x}")).collect();
        let mut empty = vec![""; most];
        empty[0] = "x";
        let full = record(json!({ "Cmd": empty, "Env": short })).expect("record");
        assert!(full.len() + 8 * 2 * most < 2 << 20);
    }

    #[test]
    fn a_config_of_exactly_1_mib_is_read() {
        let mut config = r#"{"config":{"Cmd":["x"]}}"#.to_owned();
        config.push_str(&" ".repeat((1 << 20) - config.len()));
        record_in(Layer::new(), config.as_bytes()).expect("1 MiB");
        assert!(refused(record_in(
            Layer::new(),
            format!("{config} ").as_bytes()
        )));
    }

    #[test]
    fn a_config_that_is_not_one_is_refused() {
        for config in [
            json!({ "Cmd": ["a\0b"] }),
            json!({ "Cmd": ["x"], "Env": ["A=\0"] }),
            json!({ "Cmd": ["x"], "WorkingDir": "/\0" }),
            json!({ "Cmd": ["x"], "WorkingDir": "srv" }),
            json!({ "Cmd": "x" }),
        ] {
            assert!(refused(record(config.clone())), "{config}");
        }
        assert!(refused(record_in(Layer::new(), b"not json")));
        let mut huge = br#"{"config":{"Cmd":["x"]}}"#.to_vec();
        huge.resize((1 << 20) + 1, b' ');
        assert!(refused(record_in(Layer::new(), &huge)));
    }

    #[test]
    fn the_last_value_of_a_repeated_variable_wins() {
        let got = record(json!({
            "Cmd": ["x"], "Env": ["A=1", "PATH=/a", "B=2", "A=3", "PATH=/b", "HOME=/h", "HOME=/i"],
        }));
        let got = env_of(&got.expect("record"));
        assert_eq!(got, ["B=2", "A=3", "PATH=/b", "HOME=/i"]);
    }

    #[test]
    fn home_comes_from_the_users_passwd_line() {
        let passwd = "root:x:0:0::/root:/bin/sh\napp:x:100:101::/srv/app:\nnone:x:8:8:::\n";
        let home = |passwd: &str, user: &str| {
            let layer = Layer::new().file("etc/passwd", passwd);
            let config = json!({ "config": { "User": user, "Cmd": ["x"], "Env": ["PATH=/x"] } });
            env_of(&record_in(layer, config.to_string().as_bytes()).expect(user))
        };
        for (user, want) in [
            ("", "/root"),
            (":5", "/root"),
            ("app", "/srv/app"),
            ("100:7", "/srv/app"),
            ("none", "/"),
            ("9", "/"),
        ] {
            assert_eq!(
                home(passwd, user),
                ["PATH=/x", &format!("HOME={want}")],
                "{user}"
            );
        }
        // Over what `Tree::read` loads.
        let huge = format!("{passwd}{}", "#".repeat(1 << 20));
        for user in ["", "100", "100:7"] {
            assert_eq!(home(&huge, user), ["PATH=/x", "HOME=/"], "{user}");
        }
    }

    #[test]
    fn an_unreadable_passwd_gives_the_root_directory() {
        for layer in [Layer::new(), Layer::new().symlink("etc/passwd", "passwd")] {
            let got = record_in(layer, br#"{"config":{"Cmd":["x"]}}"#).expect("record");
            assert_eq!(env_of(&got), [PATH, "HOME=/"]);
        }
    }

    #[test]
    fn an_empty_entrypoint_string_is_no_entrypoint() {
        let got = record(json!({ "Entrypoint": [""], "Cmd": ["c"] }));
        assert_eq!(
            got.expect("record"),
            expected(0, 0, "/", &["c"], &[PATH, HOME])
        );
        for config in [
            json!({ "Entrypoint": [""] }),
            json!({ "Cmd": [""] }),
            json!({ "Entrypoint": ["", "a"] }),
        ] {
            assert!(refused(record(config.clone())), "{config}");
        }
    }

    #[test]
    fn bytes_match_the_guest_format() {
        // What `tools/seed/image-fixture.sh ... -- /bin/sh -c true` writes, plus HOME.
        let want = [
            b"TMIMAGE1\0\0\0\0\0\0\0\0\0\x03\0\x02".as_slice(),
            b"/\0/bin/sh\0-c\0true\0",
            PATH.as_bytes(),
            b"\0HOME=/root\0",
        ]
        .concat();
        let got = record(json!({ "Cmd": ["/bin/sh", "-c", "true"] }));
        assert_eq!(got.expect("record"), want);
    }

    #[test]
    fn a_damaged_config_or_passwd_gives_a_bounded_record() {
        let seed = serde_json::to_vec(&json!({"config": {
            "Entrypoint": ["/bin/a"], "Cmd": ["b"], "Env": ["A=1", "HOME=/h"],
            "WorkingDir": "/w/x", "User": "app:staff",
        }}))
        .unwrap();
        let passwd = "root:x:0:0::/root:/bin/sh\napp:x:7:8::/home/app:/bin/sh\n";
        let group = "staff:x:9:app\n";
        let spool = Spool::new("record-fuzz");
        let layer = Layer::new()
            .file("etc/passwd", passwd)
            .file("etc/group", group)
            .bytes();
        let check = |tree: &mut Tree, config: &[u8]| {
            if let Ok(record) = launch_record(config, tree) {
                assert!(record.starts_with(b"TMIMAGE1"));
            }
        };
        let fresh = |layer: &[u8]| {
            for entry in std::fs::read_dir(&spool.0).unwrap() {
                std::fs::remove_file(entry.unwrap().path()).unwrap();
            }
            let mut tree = Tree::new(&spool.0);
            tree.apply(layer).unwrap();
            tree
        };
        // A record may add its working directory to the tree, so each is new.
        // Trees are files, so only every twentieth case is run.
        let mut case = 0_u32;
        crate::fuzz_support::fuzz(&seed, |config| {
            case += 1;
            if case.is_multiple_of(20) {
                check(&mut fresh(&layer), config);
            }
        });
        crate::fuzz_support::fuzz(passwd.as_bytes(), |bytes| {
            case += 1;
            if !case.is_multiple_of(20) {
                return;
            }
            let damaged = Layer::new()
                .file("etc/passwd", &String::from_utf8_lossy(bytes))
                .file("etc/group", group)
                .bytes();
            check(&mut fresh(&damaged), &seed);
        });
    }
}
