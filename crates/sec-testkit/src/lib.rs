//! Test-only support shared by the integration tests of `sec-service`, `sec-client` and
//! `sec-migrate` (a `[dev-dependencies]` crate, never published or linked into a binary).
//!
//! It holds the parts of the in-process service harnesses that do not depend on the crate under
//! test, so they are written once:
//!
//! - [`env`]: optional backends (`SEC_TEST_DATABASE_URL`, `SEC_TEST_QDRANT_URL`,
//!   `SEC_OPENFHE_WORKER`) and the `SEC_REQUIRE_*` switches that turn a skip into a failure.
//! - [`fs`]: secret files (0600) and TOML path quoting for generated configs.
//! - [`pg`]: connection parameters of `SEC_TEST_DATABASE_URL` and `pg_dump` of a test database.
//!   No host, port or install path is assumed.

pub mod env {
    use std::path::PathBuf;

    /// `true` when `var` is set to `1`.
    pub fn required(var: &str) -> bool {
        std::env::var(var).is_ok_and(|v| v == "1")
    }

    /// `None` (printing why) when an optional dependency is not configured; panics if the
    /// matching `SEC_REQUIRE_*` is `1`.
    pub fn optional<T>(require_var: &str, value: Option<T>, reason: &str) -> Option<T> {
        match value {
            Some(v) => Some(v),
            None => {
                assert!(!required(require_var), "{require_var}=1 but {reason}");
                println!("skipped: {reason}");
                None
            }
        }
    }

    /// Qdrant under test (`SEC_TEST_QDRANT_URL`, `SEC_TEST_QDRANT_API_KEY`).
    #[derive(Debug, Clone)]
    pub struct QdrantEnv {
        pub url: String,
        pub api_key: Option<String>,
    }

    impl QdrantEnv {
        /// Names of all Qdrant collections.
        pub async fn collections(&self) -> Vec<String> {
            let http = reqwest::Client::builder()
                .no_proxy()
                .build()
                .expect("http client");
            let mut req = http.get(format!("{}/collections", self.url.trim_end_matches('/')));
            if let Some(k) = &self.api_key {
                req = req.header("api-key", k);
            }
            let v: serde_json::Value = req
                .send()
                .await
                .expect("qdrant")
                .json()
                .await
                .expect("json");
            v["result"]["collections"]
                .as_array()
                .expect("collections")
                .iter()
                .filter_map(|c| c["name"].as_str().map(str::to_owned))
                .collect()
        }

        /// Qdrant collections whose name mentions collection `id` (its projection generations).
        pub async fn projections_of(&self, id: &impl std::fmt::Display) -> Vec<String> {
            let plain = id.to_string();
            let needle = plain.replace('-', "");
            self.collections()
                .await
                .into_iter()
                .filter(|n| n.contains(&plain) || n.replace('-', "").contains(&needle))
                .collect()
        }

        /// Wait (up to 30 s) until no projection of collection `id` is left.
        pub async fn wait_dropped(&self, id: &impl std::fmt::Display) {
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
            loop {
                let left = self.projections_of(id).await;
                if left.is_empty() {
                    return;
                }
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "projections were not dropped: {left:?}"
                );
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
        }
    }

    /// The configured Qdrant, or `None` (failing with `SEC_REQUIRE_QDRANT=1`).
    pub fn qdrant_env() -> Option<QdrantEnv> {
        let url = std::env::var("SEC_TEST_QDRANT_URL")
            .ok()
            .filter(|u| !u.is_empty());
        optional(
            "SEC_REQUIRE_QDRANT",
            url.map(|url| QdrantEnv {
                url,
                api_key: std::env::var("SEC_TEST_QDRANT_API_KEY").ok(),
            }),
            "SEC_TEST_QDRANT_URL is not set",
        )
    }

    /// The real OpenFHE worker (`SEC_OPENFHE_WORKER`), or `None` (failing with
    /// `SEC_REQUIRE_OPENFHE=1`).
    pub fn openfhe_worker() -> Option<PathBuf> {
        let p = std::env::var("SEC_OPENFHE_WORKER")
            .ok()
            .map(PathBuf::from)
            .filter(|p| p.is_file());
        optional(
            "SEC_REQUIRE_OPENFHE",
            p,
            "SEC_OPENFHE_WORKER is not set to an executable",
        )
    }
}

pub mod fs {
    use std::path::Path;

    /// Write `content` to a new or truncated file with mode 0600 (what the service requires of
    /// secret files).
    pub fn write_secret(path: &Path, content: &[u8]) {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .expect("create secret");
        f.write_all(content).expect("write secret");
    }

    /// `p` as a quoted TOML basic string.
    pub fn toml_str(p: &Path) -> String {
        format!("{:?}", p.display().to_string())
    }
}

pub mod pg {
    use std::path::PathBuf;

    /// Connection parameters of a `postgres://` URL, for the PostgreSQL command-line tools.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct PgConn {
        pub host: String,
        pub port: String,
        pub user: Option<String>,
        pub password: Option<String>,
    }

    impl PgConn {
        /// Parse `postgres[ql]://[user[:password]@]host[:port][/db][?…]`. Host and port come
        /// from the URL only (port 5432 when absent); nothing is assumed about the environment.
        pub fn parse(url: &str) -> Option<PgConn> {
            let rest = url
                .strip_prefix("postgres://")
                .or_else(|| url.strip_prefix("postgresql://"))?;
            let authority = rest.split(['/', '?']).next()?;
            let (auth, hostport) = match authority.rsplit_once('@') {
                Some((a, h)) => (Some(a), h),
                None => (None, authority),
            };
            let (user, password) = match auth {
                Some(a) => match a.split_once(':') {
                    Some((u, p)) => (Some(u.to_owned()), Some(p.to_owned())),
                    None => (Some(a.to_owned()), None),
                },
                None => (None, None),
            };
            let (host, port) = if let Some(v6) = hostport.strip_prefix('[') {
                let (h, after) = v6.split_once(']')?;
                (
                    h.to_owned(),
                    after.strip_prefix(':').unwrap_or("5432").to_owned(),
                )
            } else {
                match hostport.rsplit_once(':') {
                    Some((h, p)) => (h.to_owned(), p.to_owned()),
                    None => (hostport.to_owned(), "5432".to_owned()),
                }
            };
            if host.is_empty() || port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            Some(PgConn {
                host,
                port,
                user: user.filter(|u| !u.is_empty()),
                password,
            })
        }

        /// The parameters of `SEC_TEST_DATABASE_URL`, if it is set to a `postgres://` URL.
        pub fn from_env() -> Option<PgConn> {
            PgConn::parse(&std::env::var("SEC_TEST_DATABASE_URL").ok()?)
        }

        /// `program` with `-h`, `-p` and `-U` (and `PGPASSWORD`) set for this connection.
        pub fn command(&self, program: &std::path::Path) -> std::process::Command {
            let mut cmd = std::process::Command::new(program);
            cmd.args(["-h", &self.host, "-p", &self.port]);
            if let Some(u) = &self.user {
                cmd.args(["-U", u]);
            }
            if let Some(p) = &self.password {
                cmd.env("PGPASSWORD", p);
            }
            cmd
        }
    }

    /// `pg_dump` candidates in order: `$PG_DUMP`, `$PG_BINDIR/pg_dump`, the Debian/Ubuntu
    /// PostgreSQL 18 location, then `pg_dump` from `PATH` (an older `pg_dump` refuses a newer
    /// server, so the versioned location comes first).
    pub fn pg_dump_candidates() -> Vec<PathBuf> {
        let mut c = Vec::new();
        if let Ok(p) = std::env::var("PG_DUMP") {
            c.push(PathBuf::from(p));
        }
        if let Ok(d) = std::env::var("PG_BINDIR") {
            c.push(PathBuf::from(d).join("pg_dump"));
        }
        c.push(PathBuf::from("/usr/lib/postgresql/18/bin/pg_dump"));
        c.push(PathBuf::from("pg_dump"));
        c
    }

    /// `pg_dump --data-only` of database `db` on the server of `SEC_TEST_DATABASE_URL`.
    ///
    /// `None` when no URL or no working `pg_dump` is available; with `SEC_REQUIRE_PG=1` that is
    /// a panic instead, so a required check is never skipped silently.
    pub fn pg_dump(db: &str) -> Option<Vec<u8>> {
        let required = crate::env::required("SEC_REQUIRE_PG");
        let Some(conn) = PgConn::from_env() else {
            assert!(!required, "SEC_TEST_DATABASE_URL is not a postgres:// URL");
            return None;
        };
        let mut errors = Vec::new();
        for program in pg_dump_candidates() {
            let out = conn.command(&program).args(["--data-only", db]).output();
            match out {
                Ok(out) if out.status.success() => return Some(out.stdout),
                Ok(out) => errors.push(format!(
                    "{}: {}",
                    program.display(),
                    String::from_utf8_lossy(&out.stderr).trim()
                )),
                Err(e) => errors.push(format!("{}: {e}", program.display())),
            }
        }
        assert!(!required, "no pg_dump candidate succeeded: {errors:?}");
        None
    }

    #[cfg(test)]
    mod tests {
        use super::PgConn;

        fn conn(host: &str, port: &str, user: Option<&str>, pw: Option<&str>) -> PgConn {
            PgConn {
                host: host.into(),
                port: port.into(),
                user: user.map(Into::into),
                password: pw.map(Into::into),
            }
        }

        #[test]
        fn host_and_port_come_from_the_url() {
            // Regression: the leakage test used to dump 127.0.0.1:55432 whatever the URL said.
            assert_eq!(
                PgConn::parse("postgres://postgres@127.0.0.1:5432/postgres"),
                Some(conn("127.0.0.1", "5432", Some("postgres"), None))
            );
            assert_eq!(
                PgConn::parse("postgresql://u:pw@db.internal:6543/x?sslmode=require"),
                Some(conn("db.internal", "6543", Some("u"), Some("pw")))
            );
            assert_eq!(
                PgConn::parse("postgres://u@[::1]:55433/db"),
                Some(conn("::1", "55433", Some("u"), None))
            );
            assert_eq!(
                PgConn::parse("postgres://localhost/db"),
                Some(conn("localhost", "5432", None, None))
            );
        }

        #[test]
        fn malformed_urls_are_rejected() {
            for bad in ["mysql://h/db", "postgres://", "postgres://u@h:port/db"] {
                assert_eq!(PgConn::parse(bad), None, "{bad}");
            }
        }
    }
}
