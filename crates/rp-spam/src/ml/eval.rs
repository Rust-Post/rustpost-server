//! Validation metrics of a model.

use serde::{Deserialize, Serialize};

/// How a model did on a set of samples, at a 0.5 threshold. Ratios whose
/// denominator is zero are 0; `roc_auc` is `None` when the set lacks one
/// of the classes.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Evaluation {
    pub samples: u64,
    pub spam: u64,
    pub ham: u64,
    pub true_positives: u64,
    pub false_positives: u64,
    pub true_negatives: u64,
    pub false_negatives: u64,
    pub accuracy: f64,
    pub precision: f64,
    pub recall: f64,
    pub f1: f64,
    pub false_positive_rate: f64,
    pub false_negative_rate: f64,
    /// Mean log loss (natural logarithm).
    pub log_loss: f64,
    pub roc_auc: Option<f64>,
}

fn ratio(n: u64, d: u64) -> f64 {
    if d == 0 { 0.0 } else { n as f64 / d as f64 }
}

impl Evaluation {
    /// From `(probability, is_spam, log_loss)` per sample.
    pub fn from_predictions(predictions: &[(f64, bool, f64)]) -> Self {
        let mut e = Evaluation {
            samples: predictions.len() as u64,
            ..Evaluation::default()
        };
        let mut loss = 0.0;
        for (p, spam, l) in predictions {
            loss += l;
            match (*p >= 0.5, *spam) {
                (true, true) => e.true_positives += 1,
                (true, false) => e.false_positives += 1,
                (false, false) => e.true_negatives += 1,
                (false, true) => e.false_negatives += 1,
            }
        }
        e.spam = e.true_positives + e.false_negatives;
        e.ham = e.true_negatives + e.false_positives;
        e.accuracy = ratio(e.true_positives + e.true_negatives, e.samples);
        e.precision = ratio(e.true_positives, e.true_positives + e.false_positives);
        e.recall = ratio(e.true_positives, e.spam);
        e.f1 = if e.precision + e.recall > 0.0 {
            2.0 * e.precision * e.recall / (e.precision + e.recall)
        } else {
            0.0
        };
        e.false_positive_rate = ratio(e.false_positives, e.ham);
        e.false_negative_rate = ratio(e.false_negatives, e.spam);
        e.log_loss = if predictions.is_empty() {
            0.0
        } else {
            loss / predictions.len() as f64
        };
        e.roc_auc = roc_auc(predictions);
        e
    }
}

/// The area under the ROC curve: the chance that a random spam scores
/// above a random ham, ties counting half (Mann-Whitney U).
fn roc_auc(predictions: &[(f64, bool, f64)]) -> Option<f64> {
    let positives = predictions.iter().filter(|p| p.1).count();
    let negatives = predictions.len() - positives;
    if positives == 0 || negatives == 0 {
        return None;
    }
    let mut sorted: Vec<(f64, bool)> = predictions.iter().map(|p| (p.0, p.1)).collect();
    sorted.sort_by(|a, b| a.0.total_cmp(&b.0));
    // Average ranks (1-based) over ties.
    let mut rank_sum = 0.0;
    let mut i = 0;
    while i < sorted.len() {
        let mut j = i;
        while j + 1 < sorted.len() && sorted[j + 1].0 == sorted[i].0 {
            j += 1;
        }
        let rank = (i + j) as f64 / 2.0 + 1.0;
        rank_sum += rank * sorted[i..=j].iter().filter(|s| s.1).count() as f64;
        i = j + 1;
    }
    let p = positives as f64;
    Some((rank_sum - p * (p + 1.0) / 2.0) / (p * negatives as f64))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_and_ratios() {
        let e = Evaluation::from_predictions(&[
            (0.9, true, 0.1),
            (0.8, false, 1.6),
            (0.2, true, 1.6),
            (0.1, false, 0.1),
            (0.3, false, 0.3),
        ]);
        assert_eq!(
            (
                e.true_positives,
                e.false_positives,
                e.true_negatives,
                e.false_negatives
            ),
            (1, 1, 2, 1)
        );
        assert_eq!((e.spam, e.ham, e.samples), (2, 3, 5));
        assert!((e.accuracy - 0.6).abs() < 1e-12);
        assert!((e.precision - 0.5).abs() < 1e-12);
        assert!((e.recall - 0.5).abs() < 1e-12);
        assert!((e.f1 - 0.5).abs() < 1e-12);
        assert!((e.false_positive_rate - 1.0 / 3.0).abs() < 1e-12);
        assert!((e.false_negative_rate - 0.5).abs() < 1e-12);
        assert!((e.log_loss - 3.7 / 5.0).abs() < 1e-12);
        // Pairs (spam, ham): 0.9 beats all three; 0.2 beats 0.1 only.
        assert!((e.roc_auc.unwrap() - 4.0 / 6.0).abs() < 1e-12);
    }

    #[test]
    fn ties_count_half_and_one_class_has_no_auc() {
        let e = Evaluation::from_predictions(&[(0.5, true, 0.7), (0.5, false, 0.7)]);
        assert_eq!(e.roc_auc, Some(0.5));
        let e = Evaluation::from_predictions(&[(0.5, true, 0.7)]);
        assert_eq!(e.roc_auc, None);
        let e = Evaluation::from_predictions(&[]);
        assert_eq!((e.samples, e.accuracy, e.log_loss), (0, 0.0, 0.0));
    }
}
