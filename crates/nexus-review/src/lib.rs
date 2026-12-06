//! Read-only review views over an immutable snapshot or a custom data source.

pub mod adapter;
pub mod model;
pub mod snapshot;
pub mod web;

pub use adapter::{
    AdapterError, ReviewAdapter, filter_and_sort_indices, neighbors_for_id, paginate_indices,
};
pub use model::*;
pub use snapshot::{ReviewSnapshot, SnapshotReviewAdapter};
pub use web::{BoundServer, router, serve};
