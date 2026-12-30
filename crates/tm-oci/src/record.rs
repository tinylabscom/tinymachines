//! The launch record the guest reads to start an image's program, built from
//! the image configuration. The format is in `tools/boot-bundle/guest-init.c`.

use serde::Deserialize;

use crate::{Error, Tree};

/// Longest configuration parsed. It also lists the image's build history.
const MAX_CONFIG: usize = 1 << 20;
/// The guest's limits, `image_max_bytes` and `image_max_strings`.
const MAX_RECORD: usize = 65536;
const MAX_STRINGS: usize = 256;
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
/// `config`. User and group names are looked up in `tree`, after its last layer.
pub fn launch_record(config: &[u8], tree: &Tree) -> Result<Vec<u8>, Error> {
    if config.len() > MAX_CONFIG {
        return Err(Error::BadConfig("over 1 MiB"));
    }
    let config = serde_json::from_slice::<Document>(config)
        .map_err(|_| Error::BadConfig("not the JSON of an image configuration"))?
        .config
        .unwrap_or_default();
    let mut argv = config.entrypoint.unwrap_or_default();
    argv.extend(config.cmd.unwrap_or_default());
    let mut env = config.env.unwrap_or_default();
    if !env.iter().any(|variable| variable.starts_with("PATH=")) {
        env.push(DEFAULT_PATH.to_owned());
    }
    let cwd = match config.working_dir {
        Some(dir) if !dir.is_empty() => dir,
        _ => "/".to_owned(),
    };
    if argv.is_empty() {
        return Err(Error::BadConfig("no command to run"));
    }
    if argv.len() > MAX_STRINGS || env.len() > MAX_STRINGS {
        return Err(Error::BadConfig("too many arguments or variables"));
    }
    if !cwd.starts_with('/') {
        return Err(Error::BadConfig("a working directory that is not absolute"));
    }
    let (uid, gid) = user(config.user.as_deref().unwrap_or_default(), tree)?;

    let mut record = b"TMIMAGE1".to_vec();
    record.extend(uid.to_be_bytes());
    record.extend(gid.to_be_bytes());
    // Both are at most MAX_STRINGS.
    record.extend((argv.len() as u16).to_be_bytes());
    record.extend((env.len() as u16).to_be_bytes());
    for text in std::iter::once(&cwd).chain(&argv).chain(&env) {
        if text.contains('\0') {
            return Err(Error::BadConfig("a NUL in a string"));
        }
        record.extend(text.as_bytes());
        record.push(0);
    }
    if record.len() > MAX_RECORD {
        return Err(Error::BadConfig("a command and environment over 64 KiB"));
    }
    Ok(record)
}

/// The ids for `uid`, `uid:gid`, `name` or `name:group`; root when empty. A user
/// given alone gets the group its `/etc/passwd` line names, else root's.
fn user(spec: &str, tree: &Tree) -> Result<(u32, u32), Error> {
    if spec.is_empty() {
        return Ok((0, 0));
    }
    let (name, group) = match spec.split_once(':') {
        Some((name, group)) => (name, Some(group)),
        None => (spec, None),
    };
    let unknown = || Error::BadConfig("a user or group the image does not have");
    // `name:password:id:...`, where passwd has the group id next.
    let passwd = table(tree, "/etc/passwd")?;
    let (uid, primary) = match number(name) {
        Some(uid) => {
            let line = passwd
                .lines()
                .map(|line| line.split(':').collect::<Vec<_>>())
                .find(|line| line.get(2).copied().and_then(number) == Some(uid));
            let primary = line.and_then(|line| line.get(3).copied().and_then(number));
            (uid, primary.unwrap_or(0))
        }
        None => {
            let line = named(&passwd, name).ok_or_else(unknown)?;
            let id = |at: usize| line.get(at).copied().and_then(number);
            (id(2).ok_or_else(unknown)?, id(3).ok_or_else(unknown)?)
        }
    };
    let gid = match group {
        None => primary,
        Some(group) => match number(group) {
            Some(gid) => gid,
            None => named(&table(tree, "/etc/group")?, group)
                .and_then(|line| line.get(2).copied().and_then(number))
                .ok_or_else(unknown)?,
        },
    };
    // The guest refuses -1, which would leave it root.
    if uid == u32::MAX || gid == u32::MAX {
        return Err(unknown());
    }
    Ok((uid, gid))
}

/// The image's file at `path`, empty if it has none. [`Tree::read`] bounds it.
fn table(tree: &Tree, path: &str) -> Result<String, Error> {
    let bytes = tree.read(path)?.unwrap_or_default();
    Ok(String::from_utf8_lossy(&bytes).into_owned())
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
    use crate::ext4::tests::Spool;
    use crate::flatten::tests::Layer;
    use crate::{Error, Tree};

    const PATH: &str = "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
    const PASSWD: &str =
        "root:x:0:0::/root:/bin/sh\nbad:x:-1:0\napp:x:100:101:\u{e9}:/:\nmax:x:4294967295:0\n";
    const GROUP: &str = "root:x:0:\nstaff:x:50:app\n";

    fn record_in(layer: Layer, config: &[u8]) -> Result<Vec<u8>, Error> {
        static SPOOLS: AtomicU32 = AtomicU32::new(0);
        let spool = Spool::new(&format!(
            "record-{}",
            SPOOLS.fetch_add(1, Ordering::Relaxed)
        ));
        let mut tree = Tree::new(&spool.0);
        tree.apply(layer.bytes().as_slice())?;
        launch_record(config, &tree)
    }

    fn record(config: Value) -> Result<Vec<u8>, Error> {
        let layer = Layer::new()
            .file("etc/passwd", PASSWD)
            .file("etc/group", GROUP);
        record_in(layer, json!({ "config": config }).to_string().as_bytes())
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
        let want = expected(0, 0, "/srv", &["/e", "-a", "b"], &["PATH=/x", "A="]);
        assert_eq!(record.expect("record"), want);
    }

    #[test]
    fn null_env_and_cmd_parse() {
        let got = record(json!({
            "Entrypoint": ["/e"], "Cmd": null, "Env": null, "User": null, "WorkingDir": "",
        }));
        assert_eq!(got.expect("record"), expected(0, 0, "/", &["/e"], &[PATH]));
        let got = record(json!({ "Cmd": ["c"] }));
        assert_eq!(got.expect("record"), expected(0, 0, "/", &["c"], &[PATH]));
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
            "app:",
            ":5",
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
        let many = |n| vec!["a"; n];
        assert!(record(json!({ "Cmd": many(256) })).is_ok());
        assert!(refused(record(json!({ "Cmd": many(257) }))));
        // The added PATH counts too.
        assert!(record(json!({ "Cmd": ["x"], "Env": many(255) })).is_ok());
        assert!(refused(record(json!({ "Cmd": ["x"], "Env": many(256) }))));
        // Head, "/", the argument and its NUL, and PATH and its NUL.
        let room = 65536 - 20 - 2 - 1 - (PATH.len() + 1);
        let full = record(json!({ "Cmd": ["a".repeat(room)] })).expect("record");
        assert_eq!(full.len(), 65536);
        assert!(refused(record(json!({ "Cmd": ["a".repeat(room + 1)] }))));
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
    fn bytes_match_the_guest_format() {
        // What `tools/seed/image-fixture.sh ... -- /bin/sh -c true` writes.
        let want = [
            b"TMIMAGE1\0\0\0\0\0\0\0\0\0\x03\0\x01".as_slice(),
            b"/\0/bin/sh\0-c\0true\0",
            PATH.as_bytes(),
            b"\0",
        ]
        .concat();
        let got = record(json!({ "Cmd": ["/bin/sh", "-c", "true"] }));
        assert_eq!(got.expect("record"), want);
    }
}
