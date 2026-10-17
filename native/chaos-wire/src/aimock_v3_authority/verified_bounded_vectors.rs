#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum VerifiedBoundedVectorCardinalityRejection {
    BelowMinimum,
    AboveMaximum,
}

pub(super) struct VerifiedBoundedVector<T, const MIN: usize, const MAX: usize> {
    values: Vec<T>,
}

impl<T, const MIN: usize, const MAX: usize> VerifiedBoundedVector<T, MIN, MAX> {
    pub(super) fn try_new(
        values: Vec<T>,
    ) -> Result<Self, VerifiedBoundedVectorCardinalityRejection> {
        assert!(MIN <= MAX, "verified vector minimum exceeds its maximum");
        if values.len() < MIN {
            return Err(VerifiedBoundedVectorCardinalityRejection::BelowMinimum);
        }
        if values.len() > MAX {
            return Err(VerifiedBoundedVectorCardinalityRejection::AboveMaximum);
        }
        Ok(Self { values })
    }

    pub(super) fn as_slice(&self) -> &[T] {
        &self.values
    }

    #[cfg(test)]
    pub(super) fn as_mut_slice(&mut self) -> &mut [T] {
        &mut self.values
    }

    pub(super) fn into_vec(self) -> Vec<T> {
        self.values
    }
}
