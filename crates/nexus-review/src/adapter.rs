//! Read-only data source and shared list/navigation semantics.

use std::cmp::Ordering;

use crate::model::*;

#[derive(Debug, thiserror::Error)]
pub enum AdapterError {
    #[error("{0}")]
    BadRequest(String),
    #[error("{0}")]
    Internal(String),
}

pub trait ReviewAdapter: Send + Sync + 'static {
    fn overview(&self) -> Result<ReviewOverview, AdapterError>;
    fn list_items(&self, query: &ItemQuery) -> Result<ItemPage, AdapterError>;
    fn item_detail(
        &self,
        id: &str,
        query: &ItemQuery,
    ) -> Result<Option<ReviewItemDetail>, AdapterError>;
    fn list_groups(&self) -> Result<Vec<ReviewGroup>, AdapterError> {
        Ok(Vec::new())
    }
}

/// Indices in display order, before pagination. Metric values missing or NaN
/// always come last. Ties use ascending natural ID order.
pub fn filter_and_sort_indices(
    rows: &[ReviewItemRow],
    columns: &[ColumnDef],
    query: &ItemQuery,
) -> Vec<usize> {
    fn active(value: &Option<String>) -> Option<&str> {
        value.as_deref().filter(|v| !v.is_empty())
    }
    let tab = active(&query.tab);
    let status = active(&query.status);
    let tag = active(&query.tag);
    let q = query.q.as_deref().unwrap_or("").trim().to_lowercase();
    let mut indices: Vec<_> = rows
        .iter()
        .enumerate()
        .filter_map(|(i, row)| {
            let matches = tab.is_none_or(|t| row.tab_ids.iter().any(|id| id == t))
                && status.is_none_or(|s| row.status.label == s)
                && tag.is_none_or(|t| {
                    row.tags
                        .iter()
                        .any(|b| b.text == t || (t.ends_with(':') && b.text.starts_with(t)))
                })
                && (q.is_empty()
                    || [&row.id, &row.title]
                        .into_iter()
                        .chain(row.origin.iter())
                        .chain(&row.lineage)
                        .chain(row.tags.iter().map(|t| &t.text))
                        .chain(row.decision_summary.iter())
                        .chain(&row.search_terms)
                        .any(|value| value.to_lowercase().contains(&q)));
            matches.then_some(i)
        })
        .collect();
    let key = query.sort_key();
    let column = columns.iter().position(|c| c.key == key);
    let direction = |order: Ordering| match query.dir.unwrap_or_default() {
        SortDir::Asc => order,
        SortDir::Desc => order.reverse(),
    };
    let review_tags = |r: &ReviewItemRow| r.tags.iter().filter(|t| t.emphasized).count();
    indices.sort_by(|&a, &b| {
        let (a, b) = (&rows[a], &rows[b]);
        let order = match key {
            "id" => direction(natural_cmp(&a.id, &b.id)),
            "status" => direction(a.status.label.cmp(&b.status.label)),
            "review_tags" => direction(review_tags(a).cmp(&review_tags(b))),
            "tags" => direction(a.tags.len().cmp(&b.tags.len())),
            _ => match column {
                Some(i) => {
                    let value = |row: &ReviewItemRow| {
                        row.cells
                            .get(i)
                            .and_then(|c| c.sort_value)
                            .filter(|v| !v.is_nan())
                    };
                    match (value(a), value(b)) {
                        (Some(a), Some(b)) => {
                            direction(a.partial_cmp(&b).unwrap_or(Ordering::Equal))
                        }
                        (Some(_), None) => Ordering::Less,
                        (None, Some(_)) => Ordering::Greater,
                        (None, None) => Ordering::Equal,
                    }
                }
                None => direction(natural_cmp(&a.id, &b.id)),
            },
        };
        order.then_with(|| natural_cmp(&a.id, &b.id))
    });
    indices
}

fn natural_cmp(a: &str, b: &str) -> Ordering {
    let (mut left, mut right) = (a.as_bytes(), b.as_bytes());
    while let (Some(x), Some(y)) = (left.first(), right.first()) {
        if x.is_ascii_digit() && y.is_ascii_digit() {
            fn digits(input: &[u8]) -> (&[u8], &[u8]) {
                let end = input.iter().take_while(|c| c.is_ascii_digit()).count();
                let start = input[..end].iter().take_while(|&&c| c == b'0').count();
                (&input[start..end], &input[end..])
            }
            let (x, y);
            (x, left) = digits(left);
            (y, right) = digits(right);
            let order = x.len().cmp(&y.len()).then_with(|| x.cmp(y));
            if order != Ordering::Equal {
                return order;
            }
        } else {
            if x != y {
                return x.cmp(y);
            }
            left = &left[1..];
            right = &right[1..];
        }
    }
    left.len().cmp(&right.len()).then_with(|| a.cmp(b))
}

/// Materialize a page from indices returned by [`filter_and_sort_indices`].
/// A request past the end shows the last page; an empty result has zero pages.
pub fn paginate_indices(rows: &[ReviewItemRow], indices: &[usize], query: &ItemQuery) -> ItemPage {
    let filtered = indices.len();
    let per_page = query.per_page();
    let total_pages = filtered.div_ceil(per_page);
    let page = query.page().min(total_pages.max(1));
    let start = (page - 1) * per_page;
    let items = indices[start..filtered.min(start.saturating_add(per_page))]
        .iter()
        .map(|&i| rows[i].clone())
        .collect();
    ItemPage {
        total: rows.len(),
        filtered,
        page,
        per_page,
        total_pages,
        items,
    }
}

/// Return the previous and next IDs and one-based position across all
/// filtered/sorted results, independent of pagination.
pub fn neighbors_for_id<'a>(
    rows: &'a [ReviewItemRow],
    indices: &[usize],
    id: &str,
) -> (Option<&'a str>, Option<&'a str>, Option<(usize, usize)>) {
    let Some(i) = indices.iter().position(|&i| rows[i].id == id) else {
        return (None, None, None);
    };
    let id_at = |i| indices.get(i).map(|&row: &usize| rows[row].id.as_str());
    (
        i.checked_sub(1).and_then(id_at),
        id_at(i + 1),
        Some((i + 1, indices.len())),
    )
}
