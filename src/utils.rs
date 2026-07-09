pub trait ResultExt<T, E> {
    fn ignore_err_if(self, f: impl FnOnce(&E) -> bool) -> Result<Option<T>, E>;
}

impl<T, E> ResultExt<T, E> for Result<T, E> {
    fn ignore_err_if(self, f: impl FnOnce(&E) -> bool) -> Result<Option<T>, E> {
        match self {
            Ok(v) => Ok(Some(v)),
            Err(e) if f(&e) => Ok(None),
            Err(e) => Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ignore_err_if_returns_ok_on_success() {
        let result: Result<i32, i32> = Ok(42);
        assert_eq!(result.ignore_err_if(|_| true).unwrap(), Some(42));
    }

    #[test]
    fn ignore_err_if_ignores_matched_error() {
        let result: Result<i32, i32> = Err(0);
        assert_eq!(result.ignore_err_if(|e| *e == 0).unwrap(), None);
    }

    #[test]
    fn ignore_err_if_passes_through_unmatched_error() {
        let result: Result<i32, i32> = Err(1);
        let err = result.ignore_err_if(|e| *e == 0).unwrap_err();
        assert_eq!(err, 1);
    }
}
