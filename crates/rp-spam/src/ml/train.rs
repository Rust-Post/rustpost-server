//! Training of the logistic model: AdaGrad with L2 regularisation, class
//! balancing, seeded shuffling, a deterministic 80/20 split by sample hash
//! and early stopping on the validation log loss.
//!
//! Training is pure computation; `rp-mail` runs it on the blocking pool.
//! The same samples and settings give the same model, bit for bit.

use super::eval::Evaluation;
use super::{LogisticModel, MAX_BITS, MIN_BITS, Model, log_loss, sigmoid};
use crate::features::{FeatureKey, Features};
use crate::settings::Ml;
use std::fmt;

/// One labelled message.
#[derive(Clone, Debug, PartialEq)]
pub struct Sample {
    /// From the message digest: decides the split.
    pub key: u64,
    pub spam: bool,
    pub features: Features,
}

impl Sample {
    /// The split key of a message digest (its first 8 bytes).
    pub fn key_of(digest: &[u8]) -> u64 {
        let mut bytes = [0u8; 8];
        for (b, d) in bytes.iter_mut().zip(digest) {
            *b = *d;
        }
        u64::from_le_bytes(bytes)
    }
}

/// Whether a sample is held out for validation: one in five, by key, so a
/// sample is on the same side in every training and two models are
/// compared on the same messages.
pub fn is_validation(key: u64) -> bool {
    splitmix(key).is_multiple_of(5)
}

fn splitmix(mut z: u64) -> u64 {
    z = z.wrapping_add(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// A small, seeded random number generator (xorshift64*).
#[derive(Clone, Debug)]
pub struct XorShift(u64);

impl XorShift {
    pub fn new(seed: u64) -> Self {
        Self(splitmix(seed) | 1)
    }

    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    /// Uniform in `0..n`; `n` must not be 0.
    pub fn below(&mut self, n: usize) -> usize {
        (self.next_u64() % n as u64) as usize
    }

    /// Uniform in `[0, 1)`.
    pub fn unit(&mut self) -> f64 {
        (self.next_u64() >> 11) as f64 / (1u64 << 53) as f64
    }

    pub fn shuffle<T>(&mut self, items: &mut [T]) {
        for i in (1..items.len()).rev() {
            let j = self.below(i + 1);
            items.swap(i, j);
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct TrainConfig {
    pub bits: u8,
    pub epochs: u32,
    pub learning_rate: f64,
    pub l2: f64,
    /// Samples needed of each class.
    pub min_samples: u64,
    /// Epochs without a better validation loss before stopping.
    pub patience: u32,
    pub seed: u64,
}

impl TrainConfig {
    pub fn from_settings(ml: &Ml) -> Self {
        Self {
            bits: ml.dimension_bits.clamp(MIN_BITS, MAX_BITS),
            epochs: ml.epochs.max(1),
            learning_rate: ml.learning_rate,
            l2: ml.l2,
            min_samples: ml.min_samples,
            patience: 2,
            seed: 0x005e_ed0f_5a3e,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TrainError {
    /// Fewer than `min` samples of a class (docs/spam-engine.md rule 8).
    NotEnoughSamples { spam: u64, ham: u64, min: u64 },
    /// The split left a side without both classes.
    EmptySplit,
}

impl fmt::Display for TrainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TrainError::NotEnoughSamples { spam, ham, min } => write!(
                f,
                "not enough samples: {spam} spam and {ham} ham, {min} of each needed"
            ),
            TrainError::EmptySplit => {
                write!(f, "the validation split left a side without both classes")
            }
        }
    }
}

impl std::error::Error for TrainError {}

/// A trained model and how it did.
#[derive(Clone, Debug)]
pub struct Trained {
    pub model: LogisticModel,
    /// On the validation split, by [`evaluate`].
    pub validation: Evaluation,
    pub training_samples: u64,
    pub validation_samples: u64,
    /// Epochs run, and the one whose weights were kept.
    pub epochs: u32,
    pub best_epoch: u32,
}

/// Probabilities are kept this far from 0 and 1 for the log loss, so a
/// confident mistake costs a lot but not infinitely.
const P_FLOOR: f64 = 1e-15;

/// How `model` does on the validation side of `samples`. Every model is
/// judged by this one function, so two of them compare fairly.
pub fn evaluate(model: &dyn Model, samples: &[Sample]) -> Evaluation {
    // In a fixed order, so the sums do not depend on the input's order.
    let mut held: Vec<&Sample> = samples.iter().filter(|s| is_validation(s.key)).collect();
    held.sort_by_key(|s| (s.key, s.spam));
    let predictions: Vec<(f64, bool, f64)> = held
        .into_iter()
        .map(|s| {
            let p = model.predict(&s.features);
            let p = if p.is_finite() { p } else { 0.5 };
            let clamped = p.clamp(P_FLOOR, 1.0 - P_FLOOR);
            let loss = if s.spam {
                -clamped.ln()
            } else {
                -(1.0 - clamped).ln()
            };
            (p, s.spam, loss)
        })
        .collect();
    Evaluation::from_predictions(&predictions)
}

/// Trains a model on `samples`, whose features were hashed with `key`.
/// Refuses below `config.min_samples` of either class.
pub fn train(
    samples: &[Sample],
    config: &TrainConfig,
    key: &FeatureKey,
) -> Result<Trained, TrainError> {
    let spam = samples.iter().filter(|s| s.spam).count() as u64;
    let ham = samples.len() as u64 - spam;
    if spam < config.min_samples || ham < config.min_samples {
        return Err(TrainError::NotEnoughSamples {
            spam,
            ham,
            min: config.min_samples,
        });
    }
    let bits = config.bits.clamp(MIN_BITS, MAX_BITS);
    // A fixed order whatever order the samples came in.
    let mut ordered: Vec<&Sample> = samples.iter().collect();
    ordered.sort_by_key(|s| (s.key, s.spam));
    let mut training: Vec<(Vec<(u32, f32)>, bool)> = Vec::new();
    let mut validation: Vec<(Vec<(u32, f32)>, bool)> = Vec::new();
    for sample in ordered {
        let folded = (sample.features.fold(bits), sample.spam);
        if is_validation(sample.key) {
            validation.push(folded);
        } else {
            training.push(folded);
        }
    }
    let train_spam = training.iter().filter(|s| s.1).count();
    let train_ham = training.len() - train_spam;
    if train_spam == 0 || train_ham == 0 || validation.is_empty() {
        return Err(TrainError::EmptySplit);
    }
    // Each class weighs as much as the other in total.
    let n = training.len() as f64;
    let weight_spam = n / (2.0 * train_spam as f64);
    let weight_ham = n / (2.0 * train_ham as f64);

    let size = 1usize << bits;
    let mut weights = vec![0f32; size];
    let mut squares = vec![0f32; size];
    let mut bias = 0f64;
    let mut bias_squares = 0f64;
    let lr = config.learning_rate;
    let l2 = config.l2;
    const EPSILON: f64 = 1e-8;

    let mut best_loss = f64::INFINITY;
    let mut best = (weights.clone(), bias, 0u32);
    let mut since_best = 0;
    let mut epochs = 0;
    let mut order: Vec<usize> = (0..training.len()).collect();
    let mut rng = XorShift::new(config.seed ^ training.len() as u64);
    for epoch in 1..=config.epochs.max(1) {
        epochs = epoch;
        rng.shuffle(&mut order);
        for &i in &order {
            let (x, spam) = &training[i];
            let mut z = bias;
            for (j, v) in x {
                z += f64::from(weights[*j as usize]) * f64::from(*v);
            }
            let p = sigmoid(z);
            let g =
                (p - if *spam { 1.0 } else { 0.0 }) * if *spam { weight_spam } else { weight_ham };
            for (j, v) in x {
                let j = *j as usize;
                let w = f64::from(weights[j]);
                let grad = g * f64::from(*v) + l2 * w;
                let sq = f64::from(squares[j]) + grad * grad;
                squares[j] = sq as f32;
                weights[j] = (w - lr * grad / (sq.sqrt() + EPSILON)) as f32;
            }
            bias_squares += g * g;
            bias -= lr * g / (bias_squares.sqrt() + EPSILON);
        }
        let loss = validation
            .iter()
            .map(|(x, spam)| {
                let mut z = bias;
                for (j, v) in x {
                    z += f64::from(weights[*j as usize]) * f64::from(*v);
                }
                log_loss(z, *spam)
            })
            .sum::<f64>()
            / validation.len() as f64;
        if loss < best_loss {
            best_loss = loss;
            best = (weights.clone(), bias, epoch);
            since_best = 0;
        } else {
            since_best += 1;
            if since_best >= config.patience.max(1) {
                break;
            }
        }
    }
    let (weights, bias, best_epoch) = best;
    let model = LogisticModel::from_parts(bits, bias as f32, weights, key);
    let evaluation = evaluate(&model, samples);
    Ok(Trained {
        model,
        validation: evaluation,
        training_samples: training.len() as u64,
        validation_samples: validation.len() as u64,
        epochs,
        best_epoch,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(key: u64, spam: bool, hashes: &[u32]) -> Sample {
        let value = 1.0 / (hashes.len() as f32).sqrt();
        let mut entries: Vec<(u32, f32)> = hashes.iter().map(|h| (*h, value)).collect();
        entries.sort_by_key(|e| e.0);
        entries.dedup_by_key(|e| e.0);
        Sample {
            key,
            spam,
            features: Features::from_entries(entries).unwrap(),
        }
    }

    fn config(min: u64) -> TrainConfig {
        TrainConfig {
            bits: 12,
            epochs: 10,
            learning_rate: 0.1,
            l2: 1e-6,
            min_samples: min,
            patience: 2,
            seed: 1,
        }
    }

    fn separable(n: u64) -> Vec<Sample> {
        let mut rng = XorShift::new(9);
        (0..n)
            .map(|i| {
                let spam = i % 2 == 0;
                let base = if spam { 100 } else { 200 };
                let mut hashes: Vec<u32> = (0..5).map(|_| base + rng.below(20) as u32).collect();
                hashes.push(1000 + rng.below(50) as u32);
                sample(rng.next_u64(), spam, &hashes)
            })
            .collect()
    }

    #[test]
    fn the_split_is_about_one_in_five_and_stable() {
        let held = (0..10_000u64).filter(|k| is_validation(*k)).count();
        assert!((1800..2200).contains(&held), "{held}");
        assert_eq!(is_validation(42), is_validation(42));
    }

    #[test]
    fn training_refuses_below_the_minimum_per_class() {
        let samples = separable(40);
        assert_eq!(
            train(&samples, &config(21), &FeatureKey::new([1; 32])).unwrap_err(),
            TrainError::NotEnoughSamples {
                spam: 20,
                ham: 20,
                min: 21
            }
        );
        assert!(train(&samples, &config(20), &FeatureKey::new([1; 32])).is_ok());
    }

    #[test]
    fn a_separable_set_is_learned_and_training_is_deterministic() {
        let samples = separable(400);
        let a = train(&samples, &config(10), &FeatureKey::new([1; 32])).unwrap();
        assert!(a.validation.accuracy > 0.95, "{:?}", a.validation);
        assert!(a.validation.roc_auc.unwrap() > 0.99);
        // Input order does not matter.
        let mut reversed = samples.clone();
        reversed.reverse();
        let b = train(&reversed, &config(10), &FeatureKey::new([1; 32])).unwrap();
        assert_eq!(a.model.to_bytes(), b.model.to_bytes());
        assert_eq!(a.validation, b.validation);
        assert_eq!(
            a.training_samples + a.validation_samples,
            samples.len() as u64
        );
    }

    #[test]
    fn unbalanced_classes_still_learn_the_small_one() {
        let mut samples = separable(400);
        // Keep one spam in eight.
        let mut n = 0;
        samples.retain(|s| {
            n += 1;
            !s.spam || n % 8 == 1
        });
        let trained = train(&samples, &config(10), &FeatureKey::new([1; 32])).unwrap();
        assert!(trained.validation.recall > 0.8, "{:?}", trained.validation);
    }

    #[test]
    fn the_rng_is_seeded() {
        let mut a = XorShift::new(5);
        let mut b = XorShift::new(5);
        let mut c = XorShift::new(6);
        let x: Vec<u64> = (0..4).map(|_| a.next_u64()).collect();
        let y: Vec<u64> = (0..4).map(|_| b.next_u64()).collect();
        let z: Vec<u64> = (0..4).map(|_| c.next_u64()).collect();
        assert_eq!(x, y);
        assert_ne!(x, z);
        assert!((0..1000).all(|_| a.unit() < 1.0));
    }
}
