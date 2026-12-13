//! One renewal per run. cli-common v0.57.0 has this type as
//! `pk_cli_auth::reauth::RunRenewal`, and it goes from here at the next pin.

use std::cell::RefCell;

use pk_cli_core::CliError;

/// The renewals of one run. The first that fails is kept, also one that only did
/// not get the lock, and answers every later one: an export of many requests
/// then sends nothing and waits for nothing again for each, and stops
/// ([`failed`](Self::failed)).
#[derive(Debug, Default)]
pub struct RunRenewal {
    failed: RefCell<Option<CliError>>,
}

impl RunRenewal {
    /// Whether a renewal failed: the run has no sign-in to go on with.
    pub fn failed(&self) -> bool {
        self.failed.borrow().is_some()
    }

    pub fn renew<T>(&self, renew: impl FnOnce() -> Result<T, CliError>) -> Result<T, CliError> {
        if let Some(e) = &*self.failed.borrow() {
            return Err(e.clone());
        }
        let done = renew();
        *self.failed.borrow_mut() = done.as_ref().err().cloned();
        done
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_first_failure_answers_for_the_rest_of_the_run() {
        let run = RunRenewal::default();
        assert_eq!(run.renew(|| Ok(1)).unwrap(), 1);
        let busy = || Err::<(), _>(CliError::Upstream("busy".into()));
        assert!(!run.failed());
        assert!(run.renew(busy).is_err());
        assert!(run.failed());
        let e = run.renew(|| -> Result<(), _> { panic!("asked again") });
        assert_eq!(e.unwrap_err().message(), "busy");
    }
}
