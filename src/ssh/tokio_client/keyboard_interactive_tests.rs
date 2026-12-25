// Copyright 2025 Lablup Inc. and Jeongkyu Shin
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
use std::borrow::Cow;
use std::collections::VecDeque;
use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use russh::client::Handle;
use russh::keys::ssh_key::public::KeyData;
use russh::keys::ssh_key::{Algorithm, LineEnding};
use russh::keys::{PrivateKey, PublicKey};
use russh::server::{self, Auth};
use russh::{MethodKind, MethodSet};
use zeroize::Zeroizing;

use super::super::authentication::{
    AuthMethod, ServerCheckMethod, authenticate_with_prompter, is_retryable_rejection,
};
use super::super::login_prompt::{LoginPrompter, lock_auth_prompt, timeout_except_prompts};
use super::super::login_wait::connect_again_once;
use super::super::{ClientHandler, Error};
use super::{MAX_PROMPTS, MAX_ROUNDS, MAX_TEXT_BYTES, display_paragraph, escape_lines};

use MethodKind::{KeyboardInteractive, Password, PublicKey as Publickey};

/// Bounds every login, so an unanswered information request fails the test.
const LOGIN_TIMEOUT: Duration = Duration::from_secs(20);

// ------------------------------------------------------------------- server

#[derive(Clone)]
enum Verdict {
    Accept,
    Reject,
    /// This attempt succeeded and one of these methods has to follow.
    Partial(&'static [MethodKind]),
    HangUp,
}

/// One information request: name, instructions, and prompts with echo flags.
type Round = (&'static str, &'static str, &'static [(&'static str, bool)]);

const CODE: Round = ("", "", &[("Code: ", false)]);

#[derive(Clone)]
struct Script {
    /// Methods listed after `none`.
    methods: &'static [MethodKind],
    none: Verdict,
    /// Rounds and verdict of each keyboard-interactive attempt. The last one
    /// repeats.
    attempts: Vec<(Vec<Round>, Verdict)>,
    password: Verdict,
    /// Verdicts for keys; every other key is rejected.
    keys: Vec<(KeyData, Verdict)>,
    /// Hang up after this long without a message.
    patience: Option<Duration>,
}

impl Default for Script {
    fn default() -> Self {
        Self {
            methods: &[Publickey, KeyboardInteractive, Password],
            none: Verdict::Reject,
            attempts: vec![(vec![CODE], Verdict::Accept)],
            password: Verdict::Reject,
            keys: Vec::new(),
            patience: None,
        }
    }
}

struct Server {
    script: Script,
    round: usize,
    attempt: usize,
    log: Log,
}

/// What the server saw, in order.
type Log = Arc<Mutex<Vec<String>>>;

impl Server {
    fn log(&self, event: impl Into<String>) {
        self.log.lock().unwrap().push(event.into());
    }

    fn answer(verdict: &Verdict) -> Result<Auth, russh::Error> {
        match verdict {
            Verdict::Accept => Ok(Auth::Accept),
            Verdict::Reject => Ok(Auth::reject()),
            Verdict::Partial(methods) => Ok(Auth::Reject {
                proceed_with_methods: Some(MethodSet::from(*methods)),
                partial_success: true,
            }),
            Verdict::HangUp => Err(russh::Error::Disconnect),
        }
    }
}

impl server::Handler for Server {
    type Error = russh::Error;

    async fn auth_none(&mut self, _user: &str) -> Result<Auth, russh::Error> {
        self.log("none");
        Self::answer(&self.script.none)
    }

    async fn auth_password(&mut self, _user: &str, password: &str) -> Result<Auth, russh::Error> {
        self.log(format!("password {password}"));
        Self::answer(&self.script.password)
    }

    async fn auth_publickey_offered(
        &mut self,
        _user: &str,
        _offer: server::PublicKeyOffer<'_>,
    ) -> Result<Auth, russh::Error> {
        Ok(Auth::Accept)
    }

    async fn auth_publickey(
        &mut self,
        _user: &str,
        key: server::VerifiedPublicKey<'_>,
    ) -> Result<Auth, russh::Error> {
        let known = self
            .script
            .keys
            .iter()
            .position(|(known, _)| known == key.public_key.key_data());
        match known {
            Some(index) => {
                self.log(format!("key {index}"));
                Self::answer(&self.script.keys[index].1)
            }
            None => {
                self.log("key ?");
                Ok(Auth::reject())
            }
        }
    }

    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        _user: &str,
        _submethods: &str,
        response: Option<server::Response<'a>>,
    ) -> Result<Auth, russh::Error> {
        match response {
            None => {
                self.round = 0;
                self.attempt += 1;
                self.log("start");
            }
            Some(answers) => {
                let answers = answers
                    .map(|answer| String::from_utf8(answer.to_vec()).unwrap())
                    .collect::<Vec<_>>();
                self.log(format!("answers {answers:?}"));
                // While the client waits for this reply, another connection
                // must be able to prompt.
                let turn = tokio::time::timeout(LOGIN_TIMEOUT / 2, lock_auth_prompt()).await;
                if turn.is_err() {
                    self.log("prompt lock held");
                }
            }
        }
        let attempts = &self.script.attempts;
        let (rounds, verdict) = &attempts[(self.attempt - 1).min(attempts.len() - 1)];
        let Some((name, instructions, prompts)) = rounds.get(self.round) else {
            return Self::answer(verdict);
        };
        self.round += 1;
        Ok(Auth::Partial {
            name: Cow::Borrowed(name),
            instructions: Cow::Borrowed(instructions),
            prompts: prompts
                .iter()
                .map(|(prompt, echo)| (Cow::Borrowed(*prompt), *echo))
                .collect::<Vec<_>>()
                .into(),
        })
    }
}

async fn connect(script: Script) -> (Handle<ClientHandler>, Log) {
    let log = Log::default();
    let mut config = server::Config::default();
    config.keys = vec![PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap()];
    config.methods = MethodSet::from(script.methods);
    config.auth_rejection_time = Duration::ZERO;
    config.auth_rejection_time_initial = Some(Duration::ZERO);
    config.inactivity_timeout = script.patience;
    let config = Arc::new(config);
    let server = Server {
        script,
        round: 0,
        attempt: 0,
        log: Arc::clone(&log),
    };
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let address: SocketAddr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        if let Ok(session) = server::run_stream(config, socket, server).await {
            let _ = session.await;
        }
    });
    let handler = ClientHandler::new("127.0.0.1".to_string(), address, ServerCheckMethod::NoCheck);
    let handle = russh::client::connect(Arc::default(), address, handler)
        .await
        .unwrap();
    (handle, log)
}

// ----------------------------------------------------------------- prompter

/// Records what the user sees and types prepared answers, then empty ones.
#[derive(Default)]
struct User {
    shown: Mutex<Vec<String>>,
    asked: Mutex<Vec<(String, bool)>>,
    answers: Mutex<VecDeque<&'static str>>,
}

impl User {
    fn typing(answers: &[&'static str]) -> Arc<Self> {
        Arc::new(Self {
            answers: Mutex::new(answers.iter().copied().collect()),
            ..Self::default()
        })
    }

    fn asked(&self) -> Vec<(String, bool)> {
        self.asked.lock().unwrap().clone()
    }
}

impl LoginPrompter for User {
    fn show(&self, text: &str) {
        self.shown.lock().unwrap().push(text.to_string());
    }

    fn ask(
        &self,
        prompt: &str,
        echo: bool,
        timeout: Duration,
        _cancelled: &AtomicBool,
    ) -> io::Result<Zeroizing<String>> {
        assert_eq!(timeout, Duration::from_secs(30));
        self.asked.lock().unwrap().push((prompt.to_string(), echo));
        let answer = self.answers.lock().unwrap().pop_front();
        Ok(Zeroizing::new(answer.unwrap_or_default().to_string()))
    }
}

fn asking(attempts: u32) -> AuthMethod {
    AuthMethod::with_keyboard_interactive_prompt(attempts, "host")
}

async fn login(
    script: Script,
    plan: Vec<AuthMethod>,
    user: &Arc<User>,
) -> (Result<(), Error>, Vec<String>) {
    let (mut handle, log) = connect(script).await;
    let prompter: Arc<dyn LoginPrompter> = Arc::<User>::clone(user);
    let result = tokio::time::timeout(
        LOGIN_TIMEOUT,
        authenticate_with_prompter(
            &mut handle,
            &"user".to_string(),
            AuthMethod::with_methods(plan),
            prompter,
            0,
            &Default::default(),
        ),
    )
    .await
    .expect("the login did not finish");
    let log = log.lock().unwrap().clone();
    (result, log)
}

fn write_key(directory: &Path, name: &str) -> (AuthMethod, PublicKey) {
    let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    let path = directory.join(name);
    crate::test_helpers::write_private(&path, key.to_openssh(LineEnding::LF).unwrap().as_bytes());
    let method = AuthMethod::with_key_file_policy(path, None, vec!["ssh-ed25519".into()]);
    (method, key.public_key().clone())
}

// -------------------------------------------------------------------- tests

#[tokio::test]
async fn one_hidden_prompt_authenticates() {
    let user = User::typing(&["123456"]);
    let (result, log) = login(Script::default(), vec![asking(3)], &user).await;
    result.unwrap();
    assert_eq!(log, ["none", "start", r#"answers ["123456"]"#]);
    assert_eq!(user.asked(), [("(user@host) Code: ".to_string(), false)]);
    assert!(user.shown.lock().unwrap().is_empty());
}

#[tokio::test]
async fn several_rounds_keep_the_order_and_echo_of_prompts() {
    let rounds: Vec<Round> = vec![
        ("", "", &[("Password: ", false), ("Name: ", true)]),
        ("Wait", "for the push", &[]),
        ("", "", &[]),
        ("", "", &[("Code: ", true), ("PIN: ", false)]),
    ];
    let script = Script {
        attempts: vec![(rounds, Verdict::Accept)],
        ..Script::default()
    };
    let user = User::typing(&["one", "two", "three", "four"]);
    let (result, log) = login(script, vec![asking(3)], &user).await;
    result.unwrap();
    assert_eq!(
        log,
        [
            "none",
            "start",
            r#"answers ["one", "two"]"#,
            "answers []",
            "answers []",
            r#"answers ["three", "four"]"#
        ]
    );
    let echo = user
        .asked()
        .iter()
        .map(|(_, echo)| *echo)
        .collect::<Vec<_>>();
    assert_eq!(echo, [false, true, true, false]);
    assert_eq!(*user.shown.lock().unwrap(), ["Wait\nfor the push\n"]);
}

#[tokio::test]
async fn server_text_is_escaped_and_keeps_line_breaks() {
    let round: Round = (
        "Na\x1b[31mme",
        "first\r\nsecond\x07\n",
        &[("\x1b]0;title\x07\nCode\r: ", false)],
    );
    let script = Script {
        attempts: vec![(vec![round], Verdict::Accept)],
        ..Script::default()
    };
    let user = User::typing(&["x"]);
    let method = AuthMethod::with_keyboard_interactive_prompt(1, "ali\x1bas");
    let (result, _) = login(script, vec![method], &user).await;
    result.unwrap();

    let shown = user.shown.lock().unwrap().concat();
    let prompt = user.asked()[0].0.clone();
    assert!(
        !(shown.clone() + &prompt)
            .chars()
            .any(|c| c.is_control() && c != '\n'),
        "{shown:?} {prompt:?}"
    );
    let lines = shown.split('\n').collect::<Vec<_>>();
    assert_eq!(lines.len(), 4, "{shown:?}");
    assert!(lines[0].starts_with("Na") && lines[0].ends_with("[31mme"));
    assert_eq!(lines[1], "first");
    assert!(lines[2].starts_with("second"));
    assert_eq!(lines[3], "");
    assert!(prompt.starts_with("(user@ali"), "{prompt:?}");
    assert_eq!(prompt.matches('\n').count(), 1, "{prompt:?}");
}

#[test]
fn long_text_is_cut_at_a_character_boundary() {
    let text = "é".repeat(MAX_TEXT_BYTES);
    let shown = escape_lines(&text);
    assert!(shown.ends_with(&format!("[{MAX_TEXT_BYTES} more bytes]")));
    assert!(shown.len() < MAX_TEXT_BYTES + 64);
    assert_eq!(display_paragraph(""), "");
    assert_eq!(display_paragraph("a"), "a\n");
    assert_eq!(display_paragraph("a\n"), "a\n");
}

#[test]
fn invisible_and_reordering_characters_are_escaped() {
    for character in [
        '\u{ad}',
        '\u{200b}',
        '\u{200e}',
        '\u{2028}',
        '\u{202e}',
        '\u{2066}',
        '\u{2069}',
        '\u{feff}',
        '\u{e0041}',
    ] {
        let shown = escape_lines(&format!("a{character}b"));
        assert_eq!(shown, format!("a{}b", character.escape_unicode()));
    }
    // Ordinary text, joined emoji and right-to-left scripts stay readable.
    for text in ["암호: é", "👩\u{200d}💻", "رمز", "می\u{200c}خواهم"] {
        assert_eq!(escape_lines(text), text);
    }
}

#[tokio::test]
async fn a_rejecting_server_sees_the_configured_number_of_attempts() {
    for attempts in [1, 3] {
        let script = Script {
            attempts: vec![(vec![CODE], Verdict::Reject)],
            ..Script::default()
        };
        let user = User::typing(&[]);
        let (result, log) = login(script, vec![asking(attempts)], &user).await;
        assert!(matches!(result, Err(Error::KeyboardInteractiveAuthFailed)));
        let starts = log.iter().filter(|event| *event == "start").count();
        assert_eq!(starts, attempts as usize);
        assert_eq!(user.asked().len(), attempts as usize);
    }
}

#[tokio::test]
async fn an_attempt_refused_before_any_request_is_not_repeated() {
    let script = Script {
        attempts: vec![(Vec::new(), Verdict::Reject)],
        ..Script::default()
    };
    let user = User::typing(&[]);
    let (result, log) = login(script, vec![asking(3)], &user).await;
    result.unwrap_err();
    assert_eq!(log, ["none", "start"]);
    assert!(user.asked().is_empty());
}

/// Parallel hosts ask in turn, so the question has to say which one asks.
#[tokio::test]
async fn the_password_question_names_the_host_escaped() {
    let script = Script {
        methods: &[Password],
        password: Verdict::Accept,
        ..Script::default()
    };
    let user = User::typing(&["secret"]);
    let method = AuthMethod::with_password_prompt(1, "ali\x1bas");
    let (result, _) = login(script, vec![method], &user).await;
    result.unwrap();
    let question = "user@ali\\u{1b}as's password: ".to_string();
    assert_eq!(user.asked(), [(question, false)]);
}

#[tokio::test]
async fn a_server_without_the_method_is_never_asked_for_it() {
    let script = Script {
        methods: &[Publickey, Password],
        password: Verdict::Accept,
        ..Script::default()
    };
    let user = User::typing(&["secret"]);
    let plan = vec![asking(3), AuthMethod::with_password_prompt(3, "host")];
    let (result, log) = login(script.clone(), plan, &user).await;
    result.unwrap();
    assert_eq!(log, ["none", "password secret"]);
    assert_eq!(
        user.asked(),
        [("user@host's password: ".to_string(), false)]
    );

    // An earlier answer already listed the methods, so nothing is probed.
    let directory = tempfile::tempdir().unwrap();
    let (key, _) = write_key(directory.path(), "key");
    let user = User::typing(&["secret"]);
    let plan = vec![key, asking(3), AuthMethod::with_password_prompt(3, "host")];
    let (result, log) = login(script, plan, &user).await;
    result.unwrap();
    assert_eq!(log, ["key ?", "password secret"]);
}

#[tokio::test]
async fn the_error_names_only_methods_that_were_tried() {
    let script = Script {
        methods: &[Publickey, Password],
        ..Script::default()
    };
    let plan = vec![asking(3), AuthMethod::with_password("wrong")];
    let (result, _) = login(script, plan, &User::typing(&[])).await;
    match result {
        Err(Error::AuthenticationExhausted { methods, .. }) => assert_eq!(methods, "password"),
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn none_authenticates_only_when_the_server_accepts_it() {
    let user = User::typing(&[]);
    let script = Script {
        none: Verdict::Accept,
        ..Script::default()
    };
    let (result, log) = login(script, vec![asking(3)], &user).await;
    result.unwrap();
    assert_eq!(log, ["none"]);

    let script = Script {
        none: Verdict::HangUp,
        ..Script::default()
    };
    let (result, log) = login(script, vec![asking(3)], &user).await;
    // Not "the server does not offer the method", which nobody knows.
    assert!(
        matches!(result, Err(Error::SshError(russh::Error::Disconnect))),
        "{result:?}"
    );
    assert_eq!(log, ["none"]);
    assert!(user.asked().is_empty());
}

#[tokio::test]
async fn a_password_is_asked_for_only_while_the_server_offers_the_method() {
    let directory = tempfile::tempdir().unwrap();
    let (key, _) = write_key(directory.path(), "key");
    let script = Script {
        methods: &[Publickey],
        ..Script::default()
    };
    let user = User::typing(&[]);
    let plan = vec![key, AuthMethod::with_password_prompt(3, "host")];
    let (result, log) = login(script.clone(), plan, &user).await;
    match result {
        Err(Error::AuthenticationExhausted { methods, .. }) => assert_eq!(methods, "publickey"),
        other => panic!("{other:?}"),
    }
    assert_eq!(log, ["key ?"]);
    assert!(user.asked().is_empty());

    // Without an earlier answer the first attempt finds out.
    let (result, log) = login(
        script,
        vec![AuthMethod::with_password_prompt(3, "host")],
        &user,
    )
    .await;
    assert!(matches!(result, Err(Error::PasswordWrong)), "{result:?}");
    assert_eq!(log, ["password "]);
}

/// Neither a collected password is sent nor a key used, whose passphrase the
/// user might have to type.
#[tokio::test]
async fn methods_the_server_does_not_list_are_skipped() {
    let directory = tempfile::tempdir().unwrap();
    let (key, _) = write_key(directory.path(), "key");
    let password = AuthMethod::with_password("collected");
    for (methods, plan, tried, expected) in [
        (
            &[Publickey][..],
            vec![key.clone(), password.clone()],
            "publickey",
            &["key ?"][..],
        ),
        (
            &[KeyboardInteractive],
            vec![asking(1), key, password.clone()],
            "keyboard-interactive",
            &["none", "start", r#"answers [""]"#],
        ),
        // Nothing was tried, so the error names what the server would take.
        (
            &[Publickey],
            vec![asking(1), password],
            "publickey",
            &["none"],
        ),
    ] {
        let script = Script {
            methods,
            attempts: vec![(vec![CODE], Verdict::Reject)],
            ..Script::default()
        };
        let (result, log) = login(script, plan, &User::typing(&[])).await;
        match result {
            Err(Error::AuthenticationExhausted { methods, .. }) => assert_eq!(methods, tried),
            other => panic!("{other:?}"),
        }
        assert_eq!(log, expected);
    }
}

/// Whoever cannot be asked has to learn it from the error, unless an answer
/// would not have helped.
#[tokio::test]
async fn a_failed_login_names_the_methods_that_nobody_could_be_asked_for() {
    const REASON: &str = "no terminal; set SSH_ASKPASS";
    let directory = tempfile::tempdir().unwrap();
    let (key, public) = write_key(directory.path(), "key");
    let skipped = AuthMethod::Skipped {
        methods: vec!["keyboard-interactive", "password"],
        reason: REASON,
    };
    let password = AuthMethod::with_password("wrong");
    let all = &[Publickey, KeyboardInteractive, Password][..];
    for (offered, verdict, others, expected) in [
        (
            all,
            Verdict::Reject,
            vec![],
            Some("keyboard-interactive and password"),
        ),
        (
            all,
            Verdict::Reject,
            vec![password],
            // The server does not list a password it has just refused.
            Some("keyboard-interactive"),
        ),
        (
            all,
            Verdict::HangUp,
            vec![],
            Some("keyboard-interactive and password"),
        ),
        (
            all,
            Verdict::Partial(&[KeyboardInteractive]),
            vec![],
            Some("keyboard-interactive"),
        ),
        (
            &[Publickey, Password],
            Verdict::Reject,
            vec![],
            Some("password"),
        ),
        (&[Publickey], Verdict::Reject, vec![], None),
    ] {
        let script = Script {
            methods: offered,
            keys: vec![(public.key_data().clone(), verdict)],
            ..Script::default()
        };
        let mut plan = vec![key.clone(), skipped.clone()];
        plan.extend(others);
        let user = User::typing(&[]);
        let (result, log) = login(script, plan, &user).await;
        let error = result.unwrap_err();
        assert!(error.is_ssh_client_failure());
        let text = error.to_string();
        match expected {
            Some(methods) => {
                let note =
                    format!("\nbssh: Skipped {methods}, because nobody can be asked: {REASON}");
                assert!(text.ends_with(&note), "{text}");
            }
            // The plan had one method, which reports its own error.
            None => assert!(matches!(error, Error::KeyAuthFailed), "{error:?}"),
        }
        // Skipped methods send nothing.
        assert_eq!(log[0], "key 0");
        assert!(!log.iter().any(|event| event == "start"), "{log:?}");
        assert!(user.asked().is_empty());
    }
}

#[tokio::test]
async fn no_password_is_asked_for_when_the_server_hung_up_before_the_turn() {
    let script = Script {
        patience: Some(Duration::from_millis(200)),
        ..Script::default()
    };
    let other_prompt = lock_auth_prompt().await;
    let user = User::typing(&[]);
    let waiting = {
        let user = Arc::clone(&user);
        tokio::spawn(async move {
            login(
                script,
                vec![AuthMethod::with_password_prompt(3, "host")],
                &user,
            )
            .await
        })
    };
    tokio::time::sleep(Duration::from_secs(1)).await;
    drop(other_prompt);
    let (result, log) = waiting.await.unwrap();
    assert!(
        matches!(result, Err(Error::SshError(russh::Error::Disconnect))),
        "{result:?}"
    );
    assert!(log.is_empty());
    assert!(user.asked().is_empty());
}

#[tokio::test]
async fn nothing_is_sent_when_nobody_can_be_asked() {
    struct Nobody;
    impl LoginPrompter for Nobody {
        fn is_available(&self) -> bool {
            false
        }
        fn show(&self, _text: &str) {
            unreachable!()
        }
        fn ask(
            &self,
            _prompt: &str,
            _echo: bool,
            _timeout: Duration,
            _cancelled: &AtomicBool,
        ) -> io::Result<Zeroizing<String>> {
            unreachable!()
        }
    }
    for method in [asking(3), AuthMethod::with_password_prompt(3, "host")] {
        let (mut handle, log) = connect(Script::default()).await;
        let error = authenticate_with_prompter(
            &mut handle,
            &"user".to_string(),
            method,
            Arc::new(Nobody),
            0,
            &Default::default(),
        )
        .await
        .unwrap_err();
        assert!(matches!(error, Error::AuthenticationPolicy(_)), "{error:?}");
        assert!(log.lock().unwrap().is_empty());
    }
}

#[tokio::test(start_paused = true)]
async fn time_spent_on_prompts_does_not_count_towards_a_timeout() {
    let second = Duration::from_secs(1);
    let waited = timeout_except_prompts(second, std::future::pending::<()>());
    assert!(waited.await.is_err());

    let answer = async {
        let _turn = lock_auth_prompt().await;
        tokio::time::sleep(20 * second).await;
    };
    assert!(timeout_except_prompts(second, answer).await.is_ok());
}

#[tokio::test]
async fn partial_success_with_a_key_file_continues_with_the_prompt() {
    let directory = tempfile::tempdir().unwrap();
    let (key, public) = write_key(directory.path(), "key");
    let script = Script {
        methods: &[Publickey],
        keys: vec![(
            public.key_data().clone(),
            Verdict::Partial(&[KeyboardInteractive]),
        )],
        ..Script::default()
    };
    for (plan, expected) in [
        (
            vec![key.clone(), asking(3)],
            &["key 0", "start", r#"answers ["1"]"#][..],
        ),
        // The prompt comes first but is only offered after the key. The key is
        // not used again, and the password, which is never listed, not at all.
        (
            vec![asking(3), AuthMethod::with_password("pw"), key.clone(), key],
            &["none", "key 0", "start", r#"answers ["1"]"#],
        ),
    ] {
        let user = User::typing(&["1"]);
        let (result, log) = login(script.clone(), plan, &user).await;
        result.unwrap();
        assert_eq!(log, expected);
    }
}

#[tokio::test]
async fn partial_success_is_not_a_login() {
    let directory = tempfile::tempdir().unwrap();
    let (key, public) = write_key(directory.path(), "key");
    let script = Script {
        keys: vec![(
            public.key_data().clone(),
            Verdict::Partial(&[KeyboardInteractive]),
        )],
        ..Script::default()
    };
    let user = User::typing(&[]);
    let (result, log) = login(script, vec![key], &user).await;
    let message = result.unwrap_err().to_string();
    assert!(
        message.contains("also requires keyboard-interactive"),
        "{message}"
    );
    assert_eq!(log, ["key 0"]);
}

#[tokio::test]
async fn a_second_key_may_be_required_but_never_the_same_one_twice() {
    let directory = tempfile::tempdir().unwrap();
    let (first, first_public) = write_key(directory.path(), "first");
    let (second, second_public) = write_key(directory.path(), "second");
    let script = Script {
        keys: vec![
            (
                first_public.key_data().clone(),
                Verdict::Partial(&[Publickey]),
            ),
            (second_public.key_data().clone(), Verdict::Accept),
        ],
        ..Script::default()
    };
    let user = User::typing(&[]);
    let plan = vec![first.clone(), first.clone(), second];
    let (result, log) = login(script.clone(), plan, &user).await;
    result.unwrap();
    assert_eq!(log, ["key 0", "key 1"]);

    // A server that never stops asking for more ends the login as well, however
    // the key is given.
    let plain = AuthMethod::with_key_file(directory.path().join("first"), None);
    for plan in [vec![first.clone(), first], vec![plain.clone(), plain]] {
        let (result, log) = login(script.clone(), plan, &user).await;
        result.unwrap_err();
        assert_eq!(log, ["key 0"]);
    }
}

#[tokio::test]
async fn partial_success_of_prompts_leads_to_the_other_method() {
    // Keyboard-interactive, then password.
    let script = Script {
        attempts: vec![(vec![CODE], Verdict::Partial(&[Password]))],
        password: Verdict::Accept,
        ..Script::default()
    };
    let user = User::typing(&["1", "secret"]);
    let plan = vec![asking(3), AuthMethod::with_password_prompt(3, "host")];
    let (result, log) = login(script, plan, &user).await;
    result.unwrap();
    assert_eq!(
        log,
        ["none", "start", r#"answers ["1"]"#, "password secret"]
    );

    // Password, then keyboard-interactive.
    let script = Script {
        password: Verdict::Partial(&[KeyboardInteractive]),
        ..Script::default()
    };
    for first in [
        AuthMethod::with_password("secret"),
        AuthMethod::with_password_prompt(3, "host"),
    ] {
        let answers: &[_] = match first {
            AuthMethod::Password(_) => &["1"],
            _ => &["secret", "1"],
        };
        let user = User::typing(answers);
        let (result, log) = login(script.clone(), vec![first, asking(3)], &user).await;
        result.unwrap();
        assert_eq!(log, ["password secret", "start", r#"answers ["1"]"#]);
    }
}

#[tokio::test]
async fn attempts_are_counted_across_a_restart() {
    let directory = tempfile::tempdir().unwrap();
    let (key, public) = write_key(directory.path(), "key");
    let script = Script {
        attempts: vec![(vec![CODE], Verdict::Reject)],
        keys: vec![(
            public.key_data().clone(),
            Verdict::Partial(&[KeyboardInteractive]),
        )],
        ..Script::default()
    };
    let user = User::typing(&[]);
    let (result, _) = login(script, vec![asking(2), key], &user).await;
    result.unwrap_err();
    assert_eq!(user.asked().len(), 2);
}

#[tokio::test]
async fn the_plan_order_decides_and_a_collected_password_is_not_an_answer() {
    let script = Script {
        password: Verdict::Reject,
        ..Script::default()
    };
    let user = User::typing(&["1"]);
    let plan = vec![AuthMethod::with_password("collected"), asking(3)];
    let (result, log) = login(script.clone(), plan, &user).await;
    result.unwrap();
    assert_eq!(log, ["password collected", "start", r#"answers ["1"]"#]);

    let user = User::typing(&["1"]);
    let plan = vec![asking(3), AuthMethod::with_password("collected")];
    let (result, log) = login(script, plan, &user).await;
    result.unwrap();
    assert_eq!(log, ["none", "start", r#"answers ["1"]"#]);
}

#[tokio::test]
async fn endless_requests_and_too_many_prompts_end_the_login() {
    const MANY: Round = ("", "", &[("x", false); MAX_PROMPTS + 1]);
    for rounds in [vec![("", "", &[][..]); MAX_ROUNDS + 1], vec![MANY]] {
        let script = Script {
            attempts: vec![(rounds, Verdict::Accept)],
            password: Verdict::Accept,
            ..Script::default()
        };
        let scripted = AuthMethod::with_keyboard_interactive(
            super::super::AuthKeyboardInteractive::new().with_response("x", "y"),
        );
        for method in [asking(3), scripted] {
            // The password would be accepted, but russh sends nothing while an
            // information request is open.
            let plan = vec![method, AuthMethod::with_password("pw")];
            let user = User::typing(&[]);
            let (result, log) = login(script.clone(), plan, &user).await;
            let error = result.unwrap_err();
            assert!(
                matches!(error, Error::KeyboardInteractiveLimit { .. }),
                "{error:?}"
            );
            assert!(error.is_ssh_client_failure());
            assert!(!log.iter().any(|event| event.starts_with("password")));
            assert!(user.asked().is_empty());
        }
    }
}

/// Every attempt may count towards the lockout of the account, so the second
/// connection of a login does not repeat one. A server may refuse a password
/// before a key and want it afterwards, so that attempt is not a repetition.
#[tokio::test]
async fn a_second_connection_does_not_repeat_a_refused_secret() {
    let directory = tempfile::tempdir().unwrap();
    let (key, public) = write_key(directory.path(), "key");
    let password = AuthMethod::with_password("wrong");
    let answers = super::super::AuthKeyboardInteractive::new().with_response("Code: ", "wrong");
    let script = || Script {
        attempts: vec![(vec![CODE], Verdict::Reject)],
        password: Verdict::Reject,
        // russh hangs up when a refusal leaves no method.
        keys: vec![(
            public.clone().into(),
            Verdict::Partial(&[Password, KeyboardInteractive]),
        )],
        ..Script::default()
    };
    for (plan, first, second) in [
        (
            vec![AuthMethod::with_keyboard_interactive(answers)],
            &["start", r#"answers ["wrong"]"#][..],
            &[][..],
        ),
        (
            vec![password, key],
            &["password wrong", "key 0", "password wrong"],
            &["key 0"],
        ),
    ] {
        // Two connections to the same server, as far as the login knows.
        let logs = connect_again_once("host", || async {
            let user = User::typing(&[]);
            let (result, first) = login(script(), plan.clone(), &user).await;
            assert!(result.is_err());
            let (result, second) = login(script(), plan.clone(), &user).await;
            assert!(result.is_err());
            Ok::<_, Error>((first, second))
        });
        assert_eq!(
            logs.await.unwrap(),
            (
                first.iter().map(ToString::to_string).collect(),
                second.iter().map(ToString::to_string).collect()
            )
        );
    }
}

/// The request would stay open and block every later method.
#[tokio::test]
async fn a_scripted_response_that_is_missing_ends_the_plan() {
    let plan = vec![
        AuthMethod::with_keyboard_interactive(super::super::AuthKeyboardInteractive::new()),
        AuthMethod::with_password("pw"),
    ];
    let (result, _) = login(Script::default(), plan, &User::typing(&[])).await;
    let error = result.unwrap_err();
    assert!(
        matches!(error, Error::KeyboardInteractiveNoResponseForPrompt(_)),
        "{error:?}"
    );
    assert!(!is_retryable_rejection(&error));

    let hostile = Error::KeyboardInteractiveNoResponseForPrompt("\x1b]0;title\x07".into());
    assert!(!hostile.to_string().chars().any(char::is_control));
}

#[tokio::test]
async fn a_connection_lost_after_a_prompt_is_reported_as_such() {
    let hang_up = Script {
        attempts: vec![(vec![CODE], Verdict::HangUp)],
        password: Verdict::HangUp,
        ..Script::default()
    };
    for (plan, prompts) in [
        (
            vec![asking(3), AuthMethod::with_password_prompt(3, "host")],
            1,
        ),
        (vec![AuthMethod::with_password_prompt(3, "host")], 1),
        // Nobody was asked, so interactive mode may still fall back.
        (
            vec![
                AuthMethod::with_password("pw"),
                asking(3),
                AuthMethod::with_password_prompt(3, "host"),
            ],
            0,
        ),
    ] {
        let user = User::typing(&[]);
        let (result, _) = login(hang_up.clone(), plan, &user).await;
        let error = result.unwrap_err();
        assert_eq!(user.asked().len(), prompts);
        assert_eq!(
            matches!(error, Error::DisconnectedAfterPrompt { .. }),
            prompts > 0,
            "{error:?}"
        );
        assert_eq!(matches!(error, Error::SshError(_)), prompts == 0);
    }
}

#[tokio::test]
async fn an_abandoned_prompt_stops_reading_and_frees_the_terminal() {
    struct Absent(Mutex<Option<std::sync::mpsc::Sender<()>>>);
    impl LoginPrompter for Absent {
        fn show(&self, _text: &str) {}
        fn ask(
            &self,
            _prompt: &str,
            _echo: bool,
            _timeout: Duration,
            cancelled: &AtomicBool,
        ) -> io::Result<Zeroizing<String>> {
            self.0.lock().unwrap().take().unwrap().send(()).unwrap();
            while !cancelled.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(io::ErrorKind::TimedOut.into())
        }
    }

    let (mut handle, _log) = connect(Script::default()).await;
    let (sender, receiver) = std::sync::mpsc::channel();
    let prompter = Arc::new(Absent(Mutex::new(Some(sender))));
    let login = tokio::spawn(async move {
        authenticate_with_prompter(
            &mut handle,
            &"user".to_string(),
            asking(3),
            prompter,
            0,
            &Default::default(),
        )
        .await
    });
    tokio::task::spawn_blocking(move || receiver.recv_timeout(LOGIN_TIMEOUT))
        .await
        .unwrap()
        .unwrap();
    login.abort();
    drop(
        tokio::time::timeout(LOGIN_TIMEOUT, lock_auth_prompt())
            .await
            .expect("the abandoned prompt still holds the terminal"),
    );
}

#[tokio::test]
async fn an_unanswered_prompt_ends_the_plan() {
    struct Asleep;
    impl LoginPrompter for Asleep {
        fn show(&self, _text: &str) {}
        fn ask(
            &self,
            _prompt: &str,
            _echo: bool,
            _timeout: Duration,
            _cancelled: &AtomicBool,
        ) -> io::Result<Zeroizing<String>> {
            Err(io::ErrorKind::TimedOut.into())
        }
    }
    let (mut handle, log) = connect(Script::default()).await;
    let plan = AuthMethod::with_methods(vec![asking(3), AuthMethod::with_password("pw")]);
    let error = authenticate_with_prompter(
        &mut handle,
        &"user".to_string(),
        plan,
        Arc::new(Asleep),
        0,
        &Default::default(),
    )
    .await
    .unwrap_err();
    assert!(matches!(
        error,
        Error::AuthenticationPromptTimeout {
            prompt: "keyboard-interactive",
            ..
        }
    ));
    assert_eq!(*log.lock().unwrap(), ["none", "start"]);
}
