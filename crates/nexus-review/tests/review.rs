use std::{future::Future, sync::Arc};

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{HeaderMap, Method, Request, StatusCode, header},
};
use nexus_review::*;
use tower::ServiceExt;

const SCRIPT: &str = "<script>alert(1)</script>";
const SPECIAL_ID: &str = "cell/10? #+λ";
const SPECIAL_PATH: &str = "/items/cell%2F10%3F%20%23%2B%CE%BB";

fn row(id: &str, value: Option<f64>) -> ReviewItemRow {
    ReviewItemRow {
        id: id.into(),
        title: format!("Cell {id}"),
        status: StatusBadge {
            label: "Ready".into(),
            tone: StatusTone::Good,
        },
        origin: None,
        lineage: vec![],
        tags: vec![],
        decision_summary: None,
        cells: vec![MetricCell {
            display: "12 ms".into(),
            sort_value: value,
        }],
        search_terms: vec![],
        tab_ids: vec![],
    }
}

fn column() -> ColumnDef {
    ColumnDef {
        key: "time & score".into(),
        label: "Latency".into(),
        tooltip: Some("Lag".into()),
        unit: Some("ms".into()),
        numeric: true,
    }
}

#[test]
fn svg_validates_directly_and_on_deserialization() {
    let svg = r#" <svg viewBox="0 0 2 2"><g opacity="1"><path d="M0 0L2 2"/></g></svg> "#;
    let checked = TrustedSvg::try_new(svg.into()).unwrap();
    assert_eq!(checked.as_str(), svg);
    let decoded: TrustedSvg =
        serde_json::from_str(&serde_json::to_string(&checked).unwrap()).unwrap();
    assert_eq!(decoded.as_str(), svg);
    for bad in [
        "<div></div>",
        "<svgfake></svg>",
        "<svg>",
        "<svg></svg><p>",
        "<svg><SCRIPT/></svg>",
        "<svg></script></svg>",
        "<svg ONLOAD \t= 'x'></svg>",
        "<svg><a href='JavAscript:foo'/></svg>",
        "<svg><foreignObject/></svg>",
        "<svg><a href='VBScript:x'/></svg>",
        "<svg><a href='Data:Text/HTML,x'/></svg>",
    ] {
        assert!(TrustedSvg::try_new(bad.into()).is_err(), "{bad}");
        assert!(
            serde_json::from_value::<TrustedSvg>(serde_json::json!(bad)).is_err(),
            "{bad}"
        );
    }
}

#[test]
fn query_normalizes_and_encodes() {
    let query = ItemQuery {
        page: Some(0),
        per_page: Some(700),
        dir: Some(SortDir::Desc),
        tab: Some("".into()),
        q: Some("a&b +/λ".into()),
        ..ItemQuery::default()
    };
    assert_eq!((query.page(), query.per_page()), (1, 500));
    assert_eq!(
        query.to_query_string(),
        "q=a%26b%20%2B%2F%CE%BB&dir=desc&per_page=500"
    );
    assert_eq!(
        ItemQuery {
            per_page: Some(0),
            ..query
        }
        .per_page(),
        1
    );
    assert_eq!(ItemQuery::default().to_query_string(), "");
}

#[test]
fn filters_match_every_search_field_and_intersect() {
    let mut matched = row("unit2", None);
    matched.title = "My Label".into();
    matched.status.label = "In review".into();
    matched.origin = Some("External".into());
    matched.lineage = vec!["Ancestor".into()];
    matched.tags = vec![TagBadge {
        text: "stage:Manual".into(),
        emphasized: true,
    }];
    matched.decision_summary = Some("Keep this".into());
    matched.search_terms = vec!["Auxiliary".into()];
    matched.tab_ids = vec!["queue".into()];
    let rows = [row("unit1", None), matched];
    let mut query = ItemQuery {
        tab: Some("queue".into()),
        status: Some("In review".into()),
        tag: Some("stage:".into()),
        ..ItemQuery::default()
    };
    for q in [
        "UNIT2",
        "label",
        "EXTERNAL",
        "ANCESTOR",
        "manual",
        "KEEP",
        "  AuxILIARY  ",
    ] {
        query.q = Some(q.into());
        assert_eq!(filter_and_sort_indices(&rows, &[], &query), [1], "{q}");
    }
    query.tag = Some("stage:Manual".into());
    assert_eq!(filter_and_sort_indices(&rows, &[], &query), [1]);
    query.tag = Some("stage:Man".into());
    assert!(filter_and_sort_indices(&rows, &[], &query).is_empty());
    query.tag = None;
    query.status = Some("in review".into());
    assert!(filter_and_sort_indices(&rows, &[], &query).is_empty());
    query.status = None;
    query.tab = Some("other".into());
    assert!(filter_and_sort_indices(&rows, &[], &query).is_empty());
}

#[test]
fn sort_paginate_and_navigate_use_the_same_order() {
    let mut rows = [
        row("cell10", Some(1.0)),
        row("cell1", None),
        row("cell20", Some(f64::NAN)),
        row("cell2", Some(2.0)),
        row("cell9999999999999999999999", Some(2.0)),
    ];
    rows[0].tags = vec![TagBadge {
        text: "note".into(),
        emphasized: true,
    }];
    rows[3].tags = vec![
        TagBadge {
            text: "noise".into(),
            emphasized: false
        };
        2
    ];
    rows[2].status.label = "Held".into();
    let columns = [column()];
    let sorted = |key: &str, dir| {
        filter_and_sort_indices(
            &rows,
            &columns,
            &ItemQuery {
                sort: Some(key.into()),
                dir: Some(dir),
                ..ItemQuery::default()
            },
        )
    };
    assert_eq!(sorted("id", SortDir::Asc), [1, 3, 0, 2, 4]);
    assert_eq!(sorted("id", SortDir::Desc), [4, 2, 0, 3, 1]);
    assert_eq!(sorted("status", SortDir::Asc), [2, 1, 3, 0, 4]);
    assert_eq!(sorted("review_tags", SortDir::Desc), [0, 1, 3, 2, 4]);
    assert_eq!(sorted("tags", SortDir::Desc), [3, 0, 1, 2, 4]);
    assert_eq!(sorted(&columns[0].key, SortDir::Asc), [0, 3, 4, 1, 2]);
    let indices = sorted(&columns[0].key, SortDir::Desc);
    assert_eq!(indices, [3, 4, 0, 1, 2]);
    let mut query = ItemQuery {
        page: Some(2),
        per_page: Some(2),
        ..ItemQuery::default()
    };
    let page = paginate_indices(&rows, &indices, &query);
    assert_eq!(
        (
            page.total,
            page.filtered,
            page.page,
            page.per_page,
            page.total_pages
        ),
        (5, 5, 2, 2, 3)
    );
    assert_eq!(
        page.items.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(),
        ["cell10", "cell1"]
    );
    assert_eq!(
        neighbors_for_id(&rows, &indices, "cell10"),
        (
            Some("cell9999999999999999999999"),
            Some("cell1"),
            Some((3, 5))
        )
    );
    assert_eq!(
        neighbors_for_id(&rows, &indices, "cell2"),
        (None, Some("cell9999999999999999999999"), Some((1, 5)))
    );
    assert_eq!(
        neighbors_for_id(&rows, &indices, "nothing"),
        (None, None, None)
    );
    query.page = Some(usize::MAX);
    let last = paginate_indices(&rows, &indices, &query);
    assert_eq!((last.page, last.items.len()), (3, 1));
    let empty = paginate_indices(&rows, &[], &query);
    assert_eq!(
        (empty.page, empty.total_pages, empty.items.len()),
        (1, 0, 0)
    );
}

fn fixture(has_groups: bool) -> ReviewSnapshot {
    let overview = ReviewOverview {
        title: "Test Run".into(),
        subtitle: "Inspect fixed results.".into(),
        badge: "Snapshot".into(),
        summary_cards: vec![SummaryCard {
            label: "Input".into(),
            value: "2".into(),
            tone: StatusTone::Neutral,
            detail: Some("rows".into()),
        }],
        advisories: vec![
            Advisory {
                tone: AdvisoryTone::Info,
                title: "Read this".into(),
                message: "Fixed report".into(),
            },
            Advisory {
                tone: AdvisoryTone::Warning,
                title: "Interpret with care".into(),
                message: "Synthetic evidence".into(),
            },
        ],
        metadata: vec![("Format".into(), "fixture".into())],
        tabs: vec![FilterTab {
            id: "in & out".into(),
            label: "Flagged".into(),
            count: 2,
        }],
        status_facets: vec![FacetCount {
            value: "Ready".into(),
            count: 2,
        }],
        tag_facets: vec![FacetCount {
            value: SCRIPT.into(),
            count: 2,
        }],
        columns: vec![column()],
        has_groups,
    };
    let items = ["1", SPECIAL_ID, ".."].map(|id| {
        let mut r = row(id, Some(12.0));
        r.title = format!("Title {SCRIPT}");
        r.tags = vec![TagBadge {
            text: format!("Tag {SCRIPT}"),
            emphasized: true,
        }];
        r.search_terms = vec!["a &/λ".into()];
        r.tab_ids = vec!["in & out".into()];
        r
    });
    let details = items.iter().map(|r| (r.id.clone(), ReviewItemDetail {
        id: r.id.clone(), title: r.title.clone(), status: r.status.clone(),
        origin: Some("Example".into()), lineage: vec!["Parent A".into(), "Parent B".into()], tags: r.tags.clone(),
        note: Some(format!("Note {SCRIPT}")), prev_id: None, next_id: None, position: None,
        kpis: vec![KpiTile { label: "Latency".into(), tooltip: None, value: "12".into(), unit: Some("ms".into()) }],
        evidence_sections: vec![EvidenceSection {
            title: "Assessment".into(), subtitle: Some("Manual".into()), badge: None,
            items: vec![("Method".into(), "Example".into())],
            reasons: vec![format!("Reason {SCRIPT}")], note: None,
        }],
        plots: vec![PlotPanel {
            title: "Waveforms".into(), caption_left: Some("Amplitude".into()), caption_center: None,
            caption_right: Some("Time".into()), wide: true, empty_label: "Missing".into(),
            svg: Some(TrustedSvg::try_new(r#"<svg viewBox="0 0 2 2"><polyline class="wf peak" points="0,0 1,1"/></svg>"#.into()).unwrap()),
        }],
        metric_groups: vec![MetricGroup { title: "Measurements".into(), subtitle: None, rows: vec![("Latency".into(), "12 ms".into())] }],
    })).collect();
    let groups = has_groups
        .then(|| ReviewGroup {
            id: "Merge A".into(),
            target_item_id: SPECIAL_ID.into(),
            member_ids: vec!["1".into()],
            status: items[0].status.clone(),
            provenance: vec!["Inference".into(), "Consensus".into()],
            summary: None,
            reasons: vec![format!("Group reason {SCRIPT}")],
        })
        .into_iter()
        .collect();
    ReviewSnapshot {
        overview,
        items: items.into(),
        details,
        groups,
    }
}

fn run(future: impl Future<Output = ()>) {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(future);
}

async fn request(app: &Router, method: Method, uri: &str) -> (StatusCode, HeaderMap, String) {
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .body(Body::empty())
        .unwrap();
    let (parts, body) = app.clone().oneshot(request).await.unwrap().into_parts();
    let body = to_bytes(body, 200_000).await.unwrap();
    (
        parts.status,
        parts.headers,
        String::from_utf8(body.to_vec()).unwrap(),
    )
}

#[test]
fn html_routes_escape_text_and_preserve_links() {
    run(async {
        let app = router(Arc::new(SnapshotReviewAdapter::new(fixture(true))));
        let query = "tab=in%20%26%20out&q=a%20%26%2F%CE%BB&page=2&per_page=1";
        let (status, headers, body) = request(&app, Method::GET, &format!("/?{query}")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            headers[header::CONTENT_SECURITY_POLICY],
            "default-src 'none'; style-src 'self'; img-src 'self' data:; script-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
        );
        assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
        assert_eq!(headers[header::REFERRER_POLICY], "no-referrer");
        for expected in [
            "Test Run",
            "Interpret with care",
            "Run metadata",
            "Flagged",
            "3 of 3 items",
            "Page 2 of 3",
            "/items/1?",
            "page=3",
            "sort=time%20%26%20score",
        ] {
            assert!(body.contains(expected), "{expected}");
        }
        assert!(!body.contains(SCRIPT));
        assert!(body.contains("Title &#60;script&#62;"));

        let (status, _, body) =
            request(&app, Method::GET, &format!("{SPECIAL_PATH}?{query}")).await;
        assert_eq!(status, StatusCode::OK);
        for expected in [
            "Title &#60;script&#62;",
            "Tag &#60;script&#62;",
            "Note &#60;script&#62;",
            "Reason &#60;script&#62;",
            "Lineage: Parent A, Parent B",
            "Auto-Curation Evidence",
            "Waveforms",
            "Full metrics",
            "3 of 3",
            "data:image/svg+xml,%3Csvg",
            "polyline.wf.peak",
            "q=a%20%26%2F%CE%BB",
            "/items/1?",
            "page=3",
        ] {
            assert!(body.contains(expected), "{expected}");
        }
        assert!(!body.contains(SCRIPT));
        assert!(!body.contains("<svg"));

        let (status, _, body) = request(&app, Method::GET, "/groups").await;
        assert_eq!(status, StatusCode::OK);
        for expected in [
            "Interpret with care",
            "Merge A",
            SPECIAL_PATH,
            "<code>1</code>",
            "Inference · Consensus",
            "Group reason &#60;script&#62;",
        ] {
            assert!(body.contains(expected), "{expected}");
        }
        assert!(!body.contains(r#"href="/items/1""#));
        assert!(!body.contains(SCRIPT));
        assert_eq!(
            request(&app, Method::GET, "/items/~..").await.0,
            StatusCode::OK
        );
        assert_eq!(
            request(&app, Method::GET, "/items/unknown").await.0,
            StatusCode::NOT_FOUND
        );
        let (status, _, all_tab_body) = request(&app, Method::GET, "/?tab=all").await;
        assert_eq!(status, StatusCode::OK);
        assert!(all_tab_body.contains(r#"<a href="/" aria-current="true">All"#));
        let (status, _, empty_tab_body) = request(&app, Method::GET, "/?tab=").await;
        assert_eq!(status, StatusCode::OK);
        assert!(!empty_tab_body.contains(r#"name="tab""#));
        let app = router(Arc::new(SnapshotReviewAdapter::new(fixture(false))));
        assert_eq!(
            request(&app, Method::GET, "/groups").await.0,
            StatusCode::NOT_FOUND
        );
    });
}

#[test]
fn json_and_assets_are_read_only() {
    run(async {
        let snapshot = fixture(true);
        let snapshot: ReviewSnapshot =
            serde_json::from_value(serde_json::to_value(snapshot).unwrap()).unwrap();
        let adapter = Arc::new(SnapshotReviewAdapter::new(snapshot));
        let bound = serve(adapter.clone(), "127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        assert_ne!(bound.addr().port(), 0);
        assert_eq!(bound.url(), format!("http://{}", bound.addr()));
        let app = router(adapter);

        let (status, headers, body) = request(&app, Method::GET, "/api/overview").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(headers[header::CONTENT_TYPE], "application/json");
        assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
        assert_eq!(headers[header::REFERRER_POLICY], "no-referrer");
        assert_eq!(
            serde_json::from_str::<ReviewOverview>(&body).unwrap().title,
            "Test Run"
        );
        let (status, _, body) =
            request(&app, Method::GET, "/api/items?per_page=1&page=2&dir=desc").await;
        assert_eq!(status, StatusCode::OK);
        let page: ItemPage = serde_json::from_str(&body).unwrap();
        assert_eq!((page.items[0].id.as_str(), page.total_pages), ("1", 3));
        let (status, _, body) = request(&app, Method::GET, &format!("/api{SPECIAL_PATH}")).await;
        assert_eq!(status, StatusCode::OK);
        let detail: ReviewItemDetail = serde_json::from_str(&body).unwrap();
        assert_eq!(
            (
                detail.id.as_str(),
                detail.prev_id.as_deref(),
                detail.position
            ),
            (SPECIAL_ID, Some("1"), Some((3, 3)))
        );
        let (status, _, body) = request(&app, Method::GET, "/api/groups").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            serde_json::from_str::<Vec<ReviewGroup>>(&body).unwrap()[0].target_item_id,
            SPECIAL_ID
        );
        assert_eq!(
            request(&app, Method::GET, "/api/items/unknown").await.0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            request(&app, Method::GET, "/api/items?dir=sideways")
                .await
                .0,
            StatusCode::BAD_REQUEST
        );
        for (path, mime, marker) in [
            (
                "/style.css",
                "text/css; charset=utf-8",
                "prefers-color-scheme",
            ),
            ("/app.js", "text/javascript; charset=utf-8", "requestSubmit"),
            ("/favicon.svg", "image/svg+xml", "<svg"),
        ] {
            let (status, headers, body) = request(&app, Method::GET, path).await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(headers[header::CONTENT_TYPE], mime);
            assert!(body.contains(marker));
        }
        for (method, path) in [
            (Method::POST, "/"),
            (Method::PUT, "/items/1"),
            (Method::DELETE, "/items/1"),
            (Method::POST, "/api/groups"),
        ] {
            assert_eq!(
                request(&app, method, path).await.0,
                StatusCode::METHOD_NOT_ALLOWED
            );
        }
        let (status, _, body) = request(&app, Method::GET, "/items/1?per_page=1&page=1").await;
        assert_eq!(status, StatusCode::OK);
        assert!(
            body.contains(r#"href="/?page=2&#38;per_page=1""#),
            "back link should track item page after crossing a page boundary: {body}"
        );
    });
}
