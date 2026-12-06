//! In-memory adapter for a fully materialized, serializable review.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::{adapter::*, model::*};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReviewSnapshot {
    pub overview: ReviewOverview,
    pub items: Vec<ReviewItemRow>,
    pub details: BTreeMap<String, ReviewItemDetail>,
    pub groups: Vec<ReviewGroup>,
}

#[derive(Clone, Debug)]
pub struct SnapshotReviewAdapter {
    snapshot: ReviewSnapshot,
}

impl SnapshotReviewAdapter {
    pub fn new(snapshot: ReviewSnapshot) -> Self {
        Self { snapshot }
    }
}

impl ReviewAdapter for SnapshotReviewAdapter {
    fn overview(&self) -> Result<ReviewOverview, AdapterError> {
        Ok(self.snapshot.overview.clone())
    }

    fn list_items(&self, query: &ItemQuery) -> Result<ItemPage, AdapterError> {
        let rows = &self.snapshot.items;
        let indices = filter_and_sort_indices(rows, &self.snapshot.overview.columns, query);
        Ok(paginate_indices(rows, &indices, query))
    }

    fn item_detail(
        &self,
        id: &str,
        query: &ItemQuery,
    ) -> Result<Option<ReviewItemDetail>, AdapterError> {
        let Some(mut detail) = self.snapshot.details.get(id).cloned() else {
            return Ok(None);
        };
        let rows = &self.snapshot.items;
        let indices = filter_and_sort_indices(rows, &self.snapshot.overview.columns, query);
        let (prev, next, position) = neighbors_for_id(rows, &indices, id);
        detail.prev_id = prev.map(str::to_owned);
        detail.next_id = next.map(str::to_owned);
        detail.position = position;
        Ok(Some(detail))
    }

    fn list_groups(&self) -> Result<Vec<ReviewGroup>, AdapterError> {
        Ok(self.snapshot.groups.clone())
    }
}
