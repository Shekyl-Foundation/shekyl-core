// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The embargo timer for one stem: its transaction's shape, its successor's
//! transit, and whether the carrier takes the hop (RV-Q1; Rick,
//! 2027-01-01 and 2027-01-02).
//!
//! **One hop value.** The shape prices verification, the connector
//! declares transit, every hop carries the pool owner's lane wait, and a
//! hop the carrier takes carries its window wait
//! ([`shekyl_relay_privacy::verify_cost::adopted_hop_ms_for`]). The draw's
//! mean, the floor and the overdue budget are each read from the one timer
//! that hop builds, so a term that moves the hop moves all three.
//!
//! **A bounded working set.** A timer is a pure function of its hop, so the
//! cache is keyed on the hop. A peer chooses the shapes it sends, and a
//! timer's draw table is up to 2 MiB (`GeometricTable`'s support bound),
//! so the cache holds [`CACHE_ENTRIES`] timers and drops the one used
//! least recently. A miss rebuilds one table: a few milliseconds at most
//! on the floor device, against the 141 ms or more the transaction's own
//! verification took at admission.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, OnceLock};

use shekyl_relay_privacy::basis::DerivationMs;
use shekyl_relay_privacy::params::DandelionParams;
use shekyl_relay_privacy::schedule::EmbargoTimer;
use shekyl_relay_privacy::verify_cost::{HopCarrier, VerifyCostRefusal, SPEC_VERIFY_COST};
use shekyl_transport_layer::{Assessment, ConnectorId, CoverClass, Declaration};

use super::cover::{cover_class, transit_ms};

/// What the pool's admission established about a transaction that prices
/// its embargo: the verification form the relay's hop carries.
///
/// The cost table prices one form, an ordinary spend with two outputs and
/// the measured authorization, at every input count and tree depth a
/// mineable spend can take. A transaction of any other form is priced at
/// the costliest cell the table holds ([`EmbargoShape::timer`]): a shorter
/// embargo than its verification needs is the privacy-losing direction,
/// and the table refuses rather than clamps (§83.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EmbargoShape {
    /// An ordinary spend: its funding inputs, the layers of its membership
    /// proof (the leaf layer included, the table's depth), and its outputs.
    Spend {
        /// Funding inputs.
        inputs: usize,
        /// FCMP++ proof layers, the leaf layer included.
        layers: u32,
        /// Outputs.
        outputs: usize,
    },
    /// A spend one of whose inputs is authorized by a scheme other than
    /// the one the table measured.
    OtherAuthorization,
    /// A persona operation.
    Persona,
    /// A proof depth the wire carries that no layer count represents.
    InvalidWireDepth,
}

impl EmbargoShape {
    /// The modal spend: one input, two outputs, the genesis tree.
    pub const MODAL: Self = Self::Spend {
        inputs: 1,
        layers: shekyl_relay_privacy::verify_cost::GENESIS_TREE_DEPTH,
        outputs: 2,
    };

    /// The parameter set for this shape on one hop, or why the table does
    /// not price it. A spend's depth and input count are checked before its
    /// output count, so a spend the table could not hold at any output
    /// count is the impossible case whatever its outputs.
    fn params(
        self,
        transit: DerivationMs,
        carrier: HopCarrier,
    ) -> Result<DandelionParams, Unpriced> {
        match self {
            Self::Spend {
                inputs,
                layers,
                outputs,
            } => {
                let params = DandelionParams::for_shape(inputs, layers, transit, carrier).map_err(
                    |refusal| {
                        Unpriced::Impossible(match refusal {
                            VerifyCostRefusal::DepthOutsideTable { .. } => "depth_outside_table",
                            VerifyCostRefusal::NoLegalShapeAtDepth { .. } => {
                                "no_legal_shape_at_depth"
                            }
                            VerifyCostRefusal::InputCountOutsideDomain { .. } => "input_count",
                        })
                    },
                )?;
                if outputs == MEASURED_OUTPUTS {
                    Ok(params)
                } else {
                    Err(Unpriced::Unmeasured)
                }
            }
            Self::OtherAuthorization | Self::Persona => Err(Unpriced::Unmeasured),
            Self::InvalidWireDepth => Err(Unpriced::Impossible("invalid_wire_depth")),
        }
    }

    /// The embargo timer for this shape on one hop. A shape the table does
    /// not price takes [`costliest`]'s (approved for alpha.14, Rick,
    /// 2027-01-02).
    ///
    /// Only a shape no mineable transaction has raises an alarm, and only
    /// the first one a process meets: a stream of them must not flood the
    /// operator's log, and the line names no transaction. A kind the table
    /// did not measure (outputs other than two, a persona operation, another
    /// authorization scheme) is ordinary traffic and logs nothing. This
    /// node's own sends take the same path, so a line for them would put
    /// the time of an own send on disk.
    pub(crate) fn timer(self, transit: DerivationMs, carrier: HopCarrier) -> Arc<PricedTimer> {
        let params = self.params(transit, carrier).unwrap_or_else(|unpriced| {
            if let Unpriced::Impossible(reason) = unpriced {
                static ALARM: std::sync::Once = std::sync::Once::new();
                ALARM.call_once(|| {
                    tracing::error!(
                        alarm = "relay_embargo_shape_unpriced",
                        reason,
                        "a transaction's shape is outside the verification table; its \
                         embargo is the costliest shape's"
                    );
                });
            }
            costliest()
                .params(transit, carrier)
                .expect("the costliest shape is a priced cell")
        });
        cached(&params)
    }
}

/// The outputs of every shape the verification table measured.
const MEASURED_OUTPUTS: usize = 2;

/// Why the verification table does not price a shape.
#[derive(Debug)]
enum Unpriced {
    /// A kind of transaction the table did not measure: ordinary traffic,
    /// priced at the costliest cell without a word.
    Unmeasured,
    /// A shape no mineable transaction has: an invalid wire depth, or a
    /// depth or input count outside the table. Priced at the costliest
    /// cell, and the process's first one raises the alarm.
    Impossible(&'static str),
}

/// The priced shape with the longest verification: its hop, and so its
/// draw, its floor and its overdue budget, are the longest on any one hop.
#[must_use]
pub fn costliest() -> EmbargoShape {
    static SHAPE: OnceLock<EmbargoShape> = OnceLock::new();
    *SHAPE.get_or_init(|| {
        let (inputs, layers, _) = SPEC_VERIFY_COST
            .populated()
            .map(|(n_in, depth, _)| {
                let cost = SPEC_VERIFY_COST
                    .f_ms(n_in, depth)
                    .expect("a populated cell is priced");
                (n_in, depth, cost)
            })
            .max_by(|a, b| a.2.total_cmp(&b.2))
            .expect("the table prices at least one cell");
        EmbargoShape::Spend {
            inputs,
            layers,
            outputs: 2,
        }
    })
}

/// Timers the cache holds: the modal and the costliest shape on each of
/// the two built connectors, the carrier on and off, is eight.
const CACHE_ENTRIES: usize = 8;

/// One hop's embargo timer, with its survival quantile at the confidence a
/// relay asks whether a stem completed (`origin_retry_one_in`, 1 in 10)
/// read once: the lane bound and the overdue budget ask for it on every
/// waiting stem and every status read, and the walk is the table's length.
#[derive(Debug)]
pub struct PricedTimer {
    timer: EmbargoTimer,
    retry_secs: u32,
}

impl PricedTimer {
    /// `timer.judge_failed_after_secs(origin_retry_one_in())`.
    #[must_use]
    pub fn retry_secs(&self) -> u32 {
        self.retry_secs
    }
}

impl std::ops::Deref for PricedTimer {
    type Target = EmbargoTimer;

    fn deref(&self) -> &EmbargoTimer {
        &self.timer
    }
}

type Timers = VecDeque<(u32, Arc<PricedTimer>)>;

fn cached(params: &DandelionParams) -> Arc<PricedTimer> {
    static TIMERS: OnceLock<Mutex<Timers>> = OnceLock::new();
    let key = params.time_between_hop_ms.ms();
    let mut timers = TIMERS
        .get_or_init(Mutex::default)
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(at) = timers.iter().position(|(hop, _)| *hop == key) {
        let entry = timers.remove(at).expect("the position was just found");
        let timer = Arc::clone(&entry.1);
        timers.push_front(entry);
        return timer;
    }
    if timers.len() == CACHE_ENTRIES {
        timers.pop_back();
    }
    let timer = EmbargoTimer::adopted(params);
    let retry_secs =
        timer.judge_failed_after_secs(shekyl_relay_privacy::params::origin_retry_one_in());
    let timer = Arc::new(PricedTimer { timer, retry_secs });
    timers.push_front((key, Arc::clone(&timer)));
    timer
}

/// The timer for a stem of `shape` to a session on `declaration`'s
/// connector, when its transit cell is assessed.
pub(super) fn embargo_timer(
    declaration: &Declaration,
    shape: EmbargoShape,
    carrier: HopCarrier,
) -> Option<Arc<PricedTimer>> {
    let Assessment::Assessed(transit) = declaration.transit_ms() else {
        return None;
    };
    Some(shape.timer(transit, carrier))
}

/// The carrier state a hop on `connector` takes when the zone's carrier is
/// `zone`: the carrier takes a hop only to an open link.
fn hop_carrier(connector: ConnectorId, zone: HopCarrier) -> HopCarrier {
    match (zone, cover_class(connector)) {
        (HopCarrier::On, Some(CoverClass::OpenLink)) => HopCarrier::On,
        _ => HopCarrier::Off,
    }
}

/// The timer with the longest hop any stemmable connector gives `shape`,
/// in a zone whose carrier is `zone`. What reads it does not know which
/// connector carries the stem: the overdue budget (the pool stores none),
/// a stem whose successor's connector cannot be read, and a test's wait.
/// The carrier, when the zone runs it, is a term of an open link's hop, so
/// a carrier zone's longest hop may be clearnet's and not Tor's.
#[must_use]
pub fn longest_timer(shape: EmbargoShape, zone: HopCarrier) -> Arc<PricedTimer> {
    let (transit, carrier) = ConnectorId::ALL
        .iter()
        .copied()
        .filter_map(|connector| {
            transit_ms(connector).map(|transit| (transit, hop_carrier(connector, zone)))
        })
        .max_by_key(|(transit, carrier)| {
            u64::from(transit.ms()) + carrier.wait().map_or(0, |wait| u64::from(wait.ms()))
        })
        .expect("a connector with an assessed transit");
    shape.timer(transit, carrier)
}

#[cfg(test)]
mod tests {
    use shekyl_relay_privacy::params::EMBARGO_MEAN_LIMIT_SECS;
    use shekyl_relay_privacy::verify_cost::SPEC_VERIFY_COST;
    use shekyl_transport_layer::ConnectorId;

    use super::{hop_carrier, transit_ms, EmbargoShape, HopCarrier};

    /// **The 30-minute limit binds every embargo the relay draws** (Rick,
    /// 2027-01-01): the timer's mean, floor included, for every priced
    /// shape on every stemmable connector, in a zone with the carrier off
    /// and in one with it on, where it takes the hops to open links. No
    /// such timer clips its draw table's tail.
    ///
    /// Red edit: the carrier term at two mean gaps between windows
    /// (`CARRIER_WINDOW_WAIT` from `2 * MEAN_CADENCE_MS`). The costliest
    /// clearnet shape's mean with that window is over the limit. That the
    /// window never reaches a Tor hop is `the_carrier_never_takes_a_tor_hop`'s.
    #[test]
    fn every_priced_embargo_is_within_the_thirty_minute_limit() {
        let mut longest = (0, None);
        for connector in ConnectorId::ALL.iter().copied() {
            let Some(transit) = transit_ms(connector) else {
                continue;
            };
            for zone in [HopCarrier::Off, HopCarrier::On] {
                let carrier = hop_carrier(connector, zone);
                for (inputs, layers, _) in SPEC_VERIFY_COST.populated() {
                    let shape = EmbargoShape::Spend {
                        inputs,
                        layers,
                        outputs: 2,
                    };
                    let timer = shape.timer(transit, carrier);
                    assert!(
                        timer.mean_secs() <= EMBARGO_MEAN_LIMIT_SECS,
                        "{connector:?}, carrier {carrier:?}, {inputs} inputs at depth \
                         {layers}: mean {} s",
                        timer.mean_secs()
                    );
                    assert!(!timer.is_truncated(), "{connector:?} {inputs}/{layers}");
                    if timer.mean_secs() > longest.0 {
                        longest = (timer.mean_secs(), Some((connector, carrier, shape)));
                    }
                }
            }
        }
        println!("longest embargo mean: {} s at {:?}", longest.0, longest.1);
    }
}
