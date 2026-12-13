//! A stored password that a run sends by itself is sent again by the next run,
//! and the one after it. When the provider does not take it, each try counts
//! toward the account's lock, or sends the person another code. So what came of
//! a try is kept beside the password, and one that did not sign in stops every
//! later run before it sends anything, until a person decides.
//!
//! [`PasswordGuard`] is that record. It sits in whatever entry holds the
//! password, flattened into its JSON, and holds neither the password nor a hash
//! of it: a random id, new whenever a password is stored, says which one it is
//! about. An entry from before there was an id has none, and is guarded too.
//!
//! One try without an answer must not sign anyone out for good, so after the
//! first a run may send the password once more, [`PAUSE_SECS`] later. The second
//! in a row stops like the rest. A try that the provider did not judge (a rate
//! limit, a server error, no connection) leaves what was on record.
//!
//! [`send_password`] is the one way to send a stored password without a person.
//! The caller holds its refresh lock and has read the entry again under it. The
//! record is written before the password goes, as [`Why::OutcomeUnknown`], so a
//! run that is killed while it waits for the answer is on record too.
//!
//! Nothing here knows the provider. The caller says with [`Unsigned`] what an
//! answer means.

use pk_cli_core::{CliError, Reason};
use serde::{Deserialize, Serialize};

/// Why a stored password is not sent again without a person.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Why {
    /// The provider said that the user name or password is wrong.
    Refused,
    /// It said that the account is locked, or past its limit of tries: one more
    /// does the most harm here.
    Locked,
    /// The password alone does not sign in: it asked for a code, which each try
    /// can send again, or for a reset.
    NeedsPerson,
    /// The password was sent and no answer says what came of it: no answer, one
    /// that does not read, or a run that was killed.
    OutcomeUnknown,
}

impl Why {
    /// `error.reason` of a run that stops for it.
    pub const fn reason(self) -> Reason {
        Reason::Provider(match self {
            Why::Refused => "password_refused",
            Why::Locked => "account_locked",
            Why::NeedsPerson => "password_needs_person",
            Why::OutcomeUnknown => "password_outcome_unknown",
        })
    }

    /// `<provider> <said>`, for a message.
    pub const fn said(self) -> &'static str {
        match self {
            Why::Refused => "refused it",
            Why::Locked => "said that the account is locked or past its limit of tries",
            Why::NeedsPerson => "asked for more than the password",
            Why::OutcomeUnknown => "gave no answer that says whether it was right",
        }
    }
}

/// How long after a first try without an answer a run may send the password
/// once more.
pub const PAUSE_SECS: u64 = 15 * 60;

/// What stopped the password from being sent again, and when.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasswordBlock {
    pub why: Why,
    /// RFC 3339, UTC.
    pub at: String,
    /// When a run may send the password once more by itself, RFC 3339, UTC.
    /// `None`: not before a person decides.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub again_at: Option<String>,
    /// The id of the password it is about.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    password_id: Option<String>,
}

/// The record beside a stored password. `#[serde(flatten)]` it into the entry.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasswordGuard {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    password_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    password_block: Option<PasswordBlock>,
}

impl PasswordGuard {
    /// For a password that a person stores now, the same one as before too.
    pub fn for_new_password() -> Result<PasswordGuard, CliError> {
        Ok(PasswordGuard {
            password_id: Some(pk_cli_auth::oauth::random_token(16)?),
            password_block: None,
        })
    }

    /// What came of the last try of the password stored now, when it did not
    /// sign in. A record of a password that was stored before this one is none.
    pub fn record(&self) -> Option<&PasswordBlock> {
        let block = self.password_block.as_ref()?;
        (block.password_id == self.password_id).then_some(block)
    }

    /// The record that stops a run at `now` (Unix seconds) from sending the
    /// password.
    pub fn blocked(&self, now: u64) -> Option<&PasswordBlock> {
        let due = |again_at: &str| again_at <= rfc3339(now).as_str();
        self.record().filter(|b| !b.again_at.as_deref().is_some_and(due))
    }

    /// A try at `now` came to `why`, after `before`. Only the first without an
    /// answer lets a run send the password again: one that a person confirmed
    /// comes after another record, and earns no more.
    fn block(&mut self, why: Why, now: u64, before: Option<&PasswordBlock>) {
        let pause = why == Why::OutcomeUnknown && before.is_none();
        self.password_block = Some(PasswordBlock {
            why,
            at: rfc3339(now),
            again_at: pause.then(|| rfc3339(now + PAUSE_SECS)),
            password_id: self.password_id.clone(),
        });
    }
}

/// Unix seconds as RFC 3339, UTC: two of them compare as text.
fn rfc3339(secs: u64) -> String {
    pk_cli_core::dates::fmt_rfc3339(i64::try_from(secs).unwrap_or(i64::MAX))
}

/// A sign-in that did not work.
#[derive(Debug)]
pub struct Unsigned {
    pub error: CliError,
    /// What that says of the password. `None` when it was not judged: nothing
    /// was sent, or the answer is a rate limit or a server error.
    pub why: Option<Why>,
}

impl Unsigned {
    /// The password did not reach the provider, or was not tried there.
    pub fn untried(error: CliError) -> Unsigned {
        Unsigned { error, why: None }
    }

    pub fn because(why: Why, error: CliError) -> Unsigned {
        Unsigned { error, why: Some(why) }
    }
}

/// Who decided that the stored password goes out now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sender<'a> {
    /// The run itself, which a record stops.
    Run,
    /// A person confirmed one try, having seen this record. It stays until the
    /// password signs in or is judged again. With another one there by now, which
    /// a run wrote while the question was open, nothing is sent.
    Person(&'a PasswordBlock),
}

/// The record a person was asked about is another one by now, or gone. The call was
/// right and nothing was sent, so this is no usage error.
const PASSWORD_STATE_CHANGED: Reason = Reason::Provider("password_state_changed");

/// `now` is the error of the record that is there.
fn state_changed(now: Option<CliError>) -> CliError {
    let nothing_sent = "since this was asked, so nothing was sent";
    let Some(now) = now else {
        let what = format!("another command signed in, or a password was stored, {nothing_sent}");
        return CliError::Other(what).because(PASSWORD_STATE_CHANGED);
    };
    let what = format!(
        "another command tried the stored password {nothing_sent}: {}",
        now.message()
    );
    let e = CliError::Other(what).because(PASSWORD_STATE_CHANGED);
    match now.remedy() {
        Some(remedy) => e.with_remedy(remedy),
        None => e,
    }
}

/// Send the password that `login`, as it was just read under the caller's lock,
/// holds: once, and not when an earlier try stops `sender`.
///
/// `guard` finds the record in the entry. `save` writes the entry under the
/// lock: before the password goes (a failure sends nothing), and again when it
/// did not sign in. After `Ok` the record is clear and the caller saves the entry
/// with what the sign-in gave. `now` is in Unix seconds. `blocked` makes the error
/// of a run that sends nothing, with the CLI's own command as the remedy
/// ([`Why::reason`] as its reason).
pub fn send_password<L, T>(
    login: &mut L,
    guard: impl Fn(&mut L) -> &mut PasswordGuard,
    now: u64,
    sender: Sender<'_>,
    save: impl Fn(&L) -> Result<(), CliError>,
    blocked: impl FnOnce(&PasswordBlock) -> CliError,
    send: impl FnOnce(&L) -> Result<T, Unsigned>,
) -> Result<T, CliError> {
    match (sender, guard(login).record()) {
        (Sender::Run, _) => {
            if let Some(block) = guard(login).blocked(now) {
                return Err(blocked(block));
            }
        }
        (Sender::Person(seen), Some(block)) if block == seen => {}
        (Sender::Person(_), now) => return Err(state_changed(now.map(blocked))),
    }
    let before = guard(login).record().cloned();
    guard(login).block(Why::OutcomeUnknown, now, before.as_ref());
    save(login)
        .map_err(|e| e.with_note("the stored password was not sent, since what came of it could not be kept"))?;
    match send(login) {
        Ok(signed_in) => {
            guard(login).password_block = None;
            Ok(signed_in)
        }
        Err(Unsigned { error, why }) => {
            match why {
                Some(why) => guard(login).block(why, now, before.as_ref()),
                None => guard(login).password_block = before,
            }
            match save(login) {
                Ok(()) => Err(error),
                // The record says "unknown" then, which stops the next run as well.
                Err(e) => Err(error.with_note(format_args!("what came of it could not be kept: {e}"))),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};

    /// An entry as a CLI keeps one.
    #[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
    struct Entry {
        password: String,
        #[serde(flatten)]
        guard: PasswordGuard,
    }

    const NOW: u64 = 1_800_000_000;

    /// One run at `now` over the entry kept as `stored`. Whether it sent the
    /// password.
    fn run(stored: &RefCell<String>, now: u64, answer: Result<(), Unsigned>) -> (bool, Result<(), CliError>) {
        run_as(Sender::Run, stored, now, answer)
    }

    fn run_as(
        sender: Sender<'_>,
        stored: &RefCell<String>,
        now: u64,
        answer: Result<(), Unsigned>,
    ) -> (bool, Result<(), CliError>) {
        let mut login: Entry = serde_json::from_str(&stored.borrow()).unwrap();
        let sent = Cell::new(false);
        let save = |l: &Entry| {
            *stored.borrow_mut() = serde_json::to_string(l).unwrap();
            Ok(())
        };
        let done = send_password(
            &mut login,
            |l| &mut l.guard,
            now,
            sender,
            save,
            |b| CliError::Auth(format!("the provider {}", b.why.said())).because(b.why.reason()),
            |_| {
                let on_record: Entry = serde_json::from_str(&stored.borrow()).unwrap();
                assert_eq!(on_record.guard.record().unwrap().why, Why::OutcomeUnknown);
                sent.set(true);
                answer
            },
        );
        if done.is_ok() {
            save(&login).unwrap();
        }
        (sent.get(), done)
    }

    fn entry(guard: PasswordGuard) -> RefCell<String> {
        let password = "dummy-password".to_string();
        RefCell::new(serde_json::to_string(&Entry { password, guard }).unwrap())
    }

    fn failed(why: Why) -> Result<(), Unsigned> {
        Err(Unsigned::because(why, CliError::Upstream("no".into())))
    }

    /// An answer that is not a sign-in stops every later run before it sends
    /// anything. The record says why and when, and the password is in the entry
    /// only once. An entry from before there was an id is guarded too.
    #[test]
    fn a_password_that_did_not_sign_in_is_not_sent_again() {
        for why in [Why::Refused, Why::Locked, Why::NeedsPerson] {
            for guard in [PasswordGuard::default(), PasswordGuard::for_new_password().unwrap()] {
                let stored = entry(guard);
                let (sent, done) = run(&stored, NOW, failed(why));
                assert!(sent && done.unwrap_err().exit_code() == 5);
                for later in [1, PAUSE_SECS, 400 * 86_400] {
                    let (sent, done) = run(&stored, NOW + later, failed(why));
                    assert!(!sent, "{why:?}");
                    assert_eq!(done.unwrap_err().reason(), Some(why.reason()));
                }
                let text = stored.borrow().clone();
                assert_eq!(text.matches("dummy-password").count(), 1, "{text}");
                assert!(text.contains(&rfc3339(NOW)), "{text}");
            }
        }
    }

    /// A first try without an answer allows one more after the pause, also when
    /// tries that were none came between. The second stops like a refusal.
    #[test]
    fn a_try_without_an_answer_allows_one_more_after_a_pause() {
        let stored = entry(PasswordGuard::default());
        let unknown = || failed(Why::OutcomeUnknown);
        assert!(run(&stored, NOW, unknown()).0);
        assert!(!run(&stored, NOW + PAUSE_SECS - 1, unknown()).0);
        let second = NOW + PAUSE_SECS;
        let untried = Unsigned::untried(CliError::Upstream("no route".into()));
        assert!(run(&stored, second, Err(untried)).0);
        assert!(run(&stored, second, unknown()).0);
        let (sent, done) = run(&stored, second + 400 * 86_400, unknown());
        assert!(!sent);
        assert_eq!(done.unwrap_err().reason(), Some(Why::OutcomeUnknown.reason()));

        // A good one in between starts over.
        let stored = entry(PasswordGuard::default());
        assert!(run(&stored, NOW, unknown()).0);
        assert!(run(&stored, second, Ok(())).1.is_ok());
        assert!(run(&stored, second, unknown()).0);
        assert!(run(&stored, second + PAUSE_SECS, unknown()).0);
    }

    /// A try the provider did not judge, and a good one, leave no record.
    #[test]
    fn a_try_that_was_not_one_and_a_good_one_leave_no_record() {
        let stored = entry(PasswordGuard::for_new_password().unwrap());
        for _ in 0..3 {
            let untried = Unsigned::untried(CliError::Upstream("no route".into()));
            let (sent, done) = run(&stored, NOW, Err(untried));
            assert!(sent && done.is_err());
        }
        assert!(run(&stored, NOW, Ok(())).1.is_ok());
        assert!(!stored.borrow().contains("password_block"), "{stored:?}");
        assert!(run(&stored, NOW, Ok(())).0);
    }

    /// Storing a password again clears it, the same one too. A record of the
    /// password before is none.
    #[test]
    fn a_password_stored_again_has_no_record() {
        let mut old = PasswordGuard::for_new_password().unwrap();
        old.block(Why::Refused, NOW, None);
        assert!(old.blocked(NOW).is_some());
        let mut again = PasswordGuard::for_new_password().unwrap();
        assert_eq!(again.record(), None);
        again.password_block = old.password_block.clone();
        assert_eq!(again.record(), None, "that is the password before");
    }

    /// A try that a person confirmed goes out past the record, which stays when
    /// the provider did not judge it. One without an answer earns no other.
    #[test]
    fn a_confirmed_try_keeps_the_record_until_it_is_judged() {
        let stored = entry(PasswordGuard::default());
        assert!(run(&stored, NOW, failed(Why::Refused)).0);
        let on_record = stored.borrow().clone();
        let seen = || {
            let login: Entry = serde_json::from_str(&stored.borrow()).unwrap();
            login.guard.record().cloned().unwrap()
        };
        let first = seen();
        let untried = Err(Unsigned::untried(CliError::Upstream("busy".into())));
        assert!(run_as(Sender::Person(&first), &stored, NOW + 9, untried).0);
        assert_eq!(*stored.borrow(), on_record);
        assert!(!run(&stored, NOW + 9, Ok(())).0);

        let unknown = failed(Why::OutcomeUnknown);
        assert!(run_as(Sender::Person(&first), &stored, NOW + 9, unknown).0);
        assert!(!run(&stored, NOW + 9 + 400 * 86_400, Ok(())).0);

        // What was confirmed is the record before that one, and after the next
        // try there is none.
        let changed = |confirmed: &PasswordBlock| {
            let (sent, done) = run_as(Sender::Person(confirmed), &stored, NOW + 10, Ok(()));
            let e = done.unwrap_err();
            assert_eq!((sent, e.exit_code()), (false, 1));
            assert_eq!(e.reason(), Some(PASSWORD_STATE_CHANGED));
        };
        changed(&first);
        let now = seen();
        assert!(run_as(Sender::Person(&now), &stored, NOW + 10, Ok(())).1.is_ok());
        changed(&now);
        assert!(run(&stored, NOW + 10, Ok(())).0);
    }

    /// What cannot be put on record is not sent.
    #[test]
    fn nothing_is_sent_when_the_record_cannot_be_kept() {
        let mut login = PasswordGuard::default();
        let e = send_password(
            &mut login,
            |g| g,
            NOW,
            Sender::Run,
            |_| Err(CliError::Other("read-only".into())),
            |_| unreachable!(),
            |_| -> Result<(), Unsigned> { panic!("sent") },
        )
        .unwrap_err();
        assert!(e.to_string().contains("was not sent"), "{e}");
    }
}
