use super::{App, Error, Result, render};
use crate::{
    auth::Browser,
    db::{
        PilotDeliverable, PilotDeliverableInput, PilotDeliverableMeta, PilotMatchKind,
        PilotMembership, PilotStore, PilotWorkspace, PilotWorkspaceInput, admin::timestamp,
    },
};
use askama::Template;
use axum::{
    Form, Json,
    extract::{FromRequest, Path, Request, State},
    http::{HeaderMap, header},
    response::{IntoResponse, Redirect, Response},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use nexus_core::now;
use serde::{Deserialize, Serialize};

pub const WORKSPACE_ROOT: &str = "/pilots/workspace";
pub const ADMIN_PILOTS: &str = "/admin/pilots";

fn pilot_store(app: &App) -> Result<&dyn PilotStore> {
    app.store.pilots().ok_or(Error::Unavailable)
}

async fn pilot_browser(app: &App, headers: &HeaderMap) -> Result<Browser> {
    let browser = app
        .auth()?
        .browser(headers)
        .await?
        .ok_or(Error::Unauthorized)?;
    if !browser.pilot_workspace_access() {
        return Err(Error::Forbidden);
    }
    Ok(browser)
}

async fn admin_browser(app: &App, headers: &HeaderMap) -> Result<Browser> {
    let browser = app
        .auth()?
        .browser(headers)
        .await?
        .ok_or(Error::Unauthorized)?;
    if !browser.admin {
        return Err(Error::Forbidden);
    }
    Ok(browser)
}

fn format_size(bytes: i64) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KiB", bytes as f64 / 1024.0)
    } else {
        format!("{:.1} MiB", bytes as f64 / (1024.0 * 1024.0))
    }
}

struct DeliverableRow {
    title: String,
    summary: String,
    filename: String,
    sha256: String,
    size_label: String,
    created_at: String,
    download_url: String,
}

impl DeliverableRow {
    fn from_meta(meta: PilotDeliverableMeta) -> Self {
        let download_url = format!(
            "{WORKSPACE_ROOT}/{}/deliverables/{}",
            meta.workspace_slug, meta.id
        );
        Self {
            title: meta.title,
            summary: meta.summary,
            filename: meta.filename,
            sha256: meta.sha256,
            size_label: format_size(meta.size_bytes),
            created_at: timestamp(meta.created_at),
            download_url,
        }
    }
}

#[derive(Template)]
#[template(path = "pilot-workspace.html")]
struct PilotWorkspaceView<'a> {
    page: super::Page<'a>,
    subject: &'a str,
    verified_email: Option<&'a str>,
    is_admin: bool,
    workspaces: Vec<PilotWorkspace>,
    selected: Option<PilotWorkspace>,
    updated_at: String,
    deliverables: Vec<DeliverableRow>,
}

fn deliverable_response(deliverable: PilotDeliverable) -> Response {
    let disposition = format!("attachment; filename=\"{}\"", deliverable.meta.filename);
    (
        [
            (header::CONTENT_TYPE, deliverable.meta.content_type),
            (header::CONTENT_DISPOSITION, disposition),
            (
                header::CONTENT_SECURITY_POLICY,
                "sandbox; default-src 'none'".into(),
            ),
            (header::CACHE_CONTROL, "no-store".into()),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff".into()),
        ],
        deliverable.data,
    )
        .into_response()
}

async fn render_workspace_page(
    app: &App,
    browser: &Browser,
    path: &str,
    slug: Option<&str>,
) -> Result<Response> {
    let store = pilot_store(app)?;
    let workspaces = if browser.admin {
        store.list_all_workspaces().await?
    } else {
        store
            .workspaces_for_principal(
                &browser.principal.subject,
                browser.session.verified_email.as_deref(),
            )
            .await?
    };

    let (selected, deliverables) = match slug {
        Some(slug) => {
            let workspace = if browser.admin {
                store.workspace(slug).await?
            } else {
                store
                    .workspace_for_principal(
                        slug,
                        &browser.principal.subject,
                        browser.session.verified_email.as_deref(),
                    )
                    .await?
            }
            .ok_or(Error::NotFound)?;
            let deliverables = if browser.admin {
                store.list_deliverables(&workspace.slug).await?
            } else {
                store
                    .list_deliverables_for_principal(
                        &workspace.slug,
                        &browser.principal.subject,
                        browser.session.verified_email.as_deref(),
                    )
                    .await?
                    .ok_or(Error::NotFound)?
            };
            (Some(workspace), deliverables)
        }
        None if workspaces.len() == 1 => {
            let workspace = workspaces[0].clone();
            let deliverables = if browser.admin {
                store.list_deliverables(&workspace.slug).await?
            } else {
                store
                    .list_deliverables_for_principal(
                        &workspace.slug,
                        &browser.principal.subject,
                        browser.session.verified_email.as_deref(),
                    )
                    .await?
                    .unwrap_or_default()
            };
            (Some(workspace), deliverables)
        }
        None => (None, Vec::new()),
    };

    let updated_at = selected
        .as_ref()
        .map(|ws| timestamp(ws.updated_at))
        .unwrap_or_default();
    let title = selected
        .as_ref()
        .map_or("Pilot workspace", |ws| ws.title.as_str());
    let view = PilotWorkspaceView {
        page: app
            .page(
                "pilot",
                path,
                title,
                "Private Phemus pilot workspace and scoped deliverables.",
            )
            .with_session(Some(browser))
            .private(true),
        subject: &browser.principal.subject,
        verified_email: browser.session.verified_email.as_deref(),
        is_admin: browser.admin,
        workspaces,
        selected,
        updated_at,
        deliverables: deliverables
            .into_iter()
            .map(DeliverableRow::from_meta)
            .collect(),
    };
    Ok(render(view)?.into_response())
}

pub async fn workspace_home(State(app): State<App>, headers: HeaderMap) -> Result<Response> {
    let browser = pilot_browser(&app, &headers).await?;
    render_workspace_page(&app, &browser, WORKSPACE_ROOT, None).await
}

pub async fn phemus_pilot_home(State(app): State<App>, headers: HeaderMap) -> Result<Response> {
    let browser = pilot_browser(&app, &headers).await?;
    render_workspace_page(&app, &browser, "/phemus/pilot", None).await
}

pub async fn workspace_detail(
    State(app): State<App>,
    Path(slug): Path<String>,
    headers: HeaderMap,
) -> Result<Response> {
    let browser = pilot_browser(&app, &headers).await?;
    let path = format!("{WORKSPACE_ROOT}/{slug}");
    render_workspace_page(&app, &browser, &path, Some(&slug)).await
}

pub async fn workspace_deliverable_download(
    State(app): State<App>,
    Path((slug, id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Response> {
    let browser = pilot_browser(&app, &headers).await?;
    let store = pilot_store(&app)?;
    let deliverable = if browser.admin {
        store.deliverable(&slug, &id).await?
    } else {
        store
            .deliverable_for_principal(
                &slug,
                &id,
                &browser.principal.subject,
                browser.session.verified_email.as_deref(),
            )
            .await?
    }
    .ok_or(Error::NotFound)?;
    Ok(deliverable_response(deliverable))
}

#[derive(Serialize)]
pub(super) struct ApiWorkspacesResponse {
    entitled: bool,
    provisioned: bool,
    workspaces: Vec<PilotWorkspace>,
}

#[derive(Serialize)]
struct ApiDeliverable {
    #[serde(flatten)]
    meta: PilotDeliverableMeta,
    download_url: String,
    api_download_url: String,
}

#[derive(Serialize)]
pub(super) struct ApiWorkspaceDetailResponse {
    workspace: PilotWorkspace,
    deliverables: Vec<ApiDeliverable>,
}

pub async fn api_list_workspaces(
    State(app): State<App>,
    headers: HeaderMap,
) -> Result<Json<ApiWorkspacesResponse>> {
    let browser = pilot_browser(&app, &headers).await?;
    let store = pilot_store(&app)?;
    let workspaces = if browser.admin {
        store.list_all_workspaces().await?
    } else {
        store
            .workspaces_for_principal(
                &browser.principal.subject,
                browser.session.verified_email.as_deref(),
            )
            .await?
    };
    Ok(Json(ApiWorkspacesResponse {
        entitled: true,
        provisioned: !workspaces.is_empty(),
        workspaces,
    }))
}

pub async fn api_get_workspace(
    State(app): State<App>,
    Path(slug): Path<String>,
    headers: HeaderMap,
) -> Result<Json<ApiWorkspaceDetailResponse>> {
    let browser = pilot_browser(&app, &headers).await?;
    let store = pilot_store(&app)?;
    let workspace = if browser.admin {
        store.workspace(&slug).await?
    } else {
        store
            .workspace_for_principal(
                &slug,
                &browser.principal.subject,
                browser.session.verified_email.as_deref(),
            )
            .await?
    }
    .ok_or(Error::NotFound)?;
    let deliverables = if browser.admin {
        store.list_deliverables(&workspace.slug).await?
    } else {
        store
            .list_deliverables_for_principal(
                &workspace.slug,
                &browser.principal.subject,
                browser.session.verified_email.as_deref(),
            )
            .await?
            .ok_or(Error::NotFound)?
    };
    let deliverables = deliverables
        .into_iter()
        .map(|meta| {
            let download_url = format!(
                "{WORKSPACE_ROOT}/{}/deliverables/{}",
                meta.workspace_slug, meta.id
            );
            let api_download_url = format!(
                "/api/v1/pilots/workspaces/{}/deliverables/{}",
                meta.workspace_slug, meta.id
            );
            ApiDeliverable {
                meta,
                download_url,
                api_download_url,
            }
        })
        .collect();
    Ok(Json(ApiWorkspaceDetailResponse {
        workspace,
        deliverables,
    }))
}

pub async fn api_download_deliverable(
    State(app): State<App>,
    Path((slug, id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Response> {
    let browser = pilot_browser(&app, &headers).await?;
    let store = pilot_store(&app)?;
    let deliverable = if browser.admin {
        store.deliverable(&slug, &id).await?
    } else {
        store
            .deliverable_for_principal(
                &slug,
                &id,
                &browser.principal.subject,
                browser.session.verified_email.as_deref(),
            )
            .await?
    }
    .ok_or(Error::NotFound)?;
    Ok(deliverable_response(deliverable))
}

struct AdminWorkspaceItem {
    workspace: PilotWorkspace,
    members: Vec<PilotMembership>,
    deliverables: Vec<PilotDeliverableMeta>,
}

#[derive(Template)]
#[template(path = "admin-pilots.html")]
struct AdminPilotsView<'a> {
    page: super::Page<'a>,
    csrf: &'a str,
    workspaces: Vec<AdminWorkspaceItem>,
}

pub async fn admin_index(State(app): State<App>, headers: HeaderMap) -> Result<Response> {
    let browser = admin_browser(&app, &headers).await?;
    let store = pilot_store(&app)?;
    let raw_workspaces = store.list_all_workspaces().await?;
    let mut workspaces = Vec::with_capacity(raw_workspaces.len());
    for workspace in raw_workspaces {
        let members = store.list_memberships(&workspace.slug).await?;
        let deliverables = store.list_deliverables(&workspace.slug).await?;
        workspaces.push(AdminWorkspaceItem {
            workspace,
            members,
            deliverables,
        });
    }
    Ok(render(AdminPilotsView {
        page: app
            .page(
                "admin",
                ADMIN_PILOTS,
                "Pilot workspaces",
                "Provision scoped Phemus pilot workspaces, principal bindings, and private deliverables.",
            )
            .with_session(Some(&browser))
            .private(true),
        csrf: &browser.session.csrf,
        workspaces,
    })?
    .into_response())
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct UpsertWorkspaceForm {
    csrf: String,
    slug: String,
    title: String,
    organization: String,
    status: String,
    onboarding_summary: String,
    scope_notes: String,
}

pub async fn admin_upsert_workspace(State(app): State<App>, request: Request) -> Result<Response> {
    let browser = admin_browser(&app, request.headers()).await?;
    let Form(form) = match Form::<UpsertWorkspaceForm>::from_request(request, &app).await {
        Ok(form) => form,
        Err(rejection) => return Ok(rejection.into_response()),
    };
    browser.csrf(&form.csrf)?;
    let store = pilot_store(&app)?;
    let status = if form.status.trim().is_empty() {
        "provisioned".into()
    } else {
        form.status.trim().to_owned()
    };
    store
        .upsert_workspace(
            Some(browser.credential()),
            PilotWorkspaceInput {
                slug: form.slug.trim().to_owned(),
                title: form.title,
                organization: form.organization,
                status,
                onboarding_summary: form.onboarding_summary,
                scope_notes: form.scope_notes,
            },
            now(),
        )
        .await?;
    Ok(Redirect::to(ADMIN_PILOTS).into_response())
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct MemberForm {
    csrf: String,
    match_kind: String,
    match_value: String,
    role_label: String,
}

pub async fn admin_bind_member(
    State(app): State<App>,
    Path(slug): Path<String>,
    request: Request,
) -> Result<Response> {
    let browser = admin_browser(&app, request.headers()).await?;
    let Form(form) = match Form::<MemberForm>::from_request(request, &app).await {
        Ok(form) => form,
        Err(rejection) => return Ok(rejection.into_response()),
    };
    browser.csrf(&form.csrf)?;
    let kind = PilotMatchKind::parse(form.match_kind.trim())?;
    pilot_store(&app)?
        .bind_member(
            Some(browser.credential()),
            &slug,
            kind,
            &form.match_value,
            &form.role_label,
            now(),
        )
        .await?;
    Ok(Redirect::to(ADMIN_PILOTS).into_response())
}

pub async fn admin_unbind_member(
    State(app): State<App>,
    Path(slug): Path<String>,
    request: Request,
) -> Result<Response> {
    let browser = admin_browser(&app, request.headers()).await?;
    let Form(form) = match Form::<MemberForm>::from_request(request, &app).await {
        Ok(form) => form,
        Err(rejection) => return Ok(rejection.into_response()),
    };
    browser.csrf(&form.csrf)?;
    let kind = PilotMatchKind::parse(form.match_kind.trim())?;
    pilot_store(&app)?
        .unbind_member(Some(browser.credential()), &slug, kind, &form.match_value)
        .await?;
    Ok(Redirect::to(ADMIN_PILOTS).into_response())
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct DeliverableForm {
    csrf: String,
    id: String,
    title: String,
    summary: String,
    filename: String,
    content_type: String,
    encoding: String,
    content: String,
}

pub async fn admin_attach_deliverable(
    State(app): State<App>,
    Path(slug): Path<String>,
    request: Request,
) -> Result<Response> {
    let browser = admin_browser(&app, request.headers()).await?;
    let Form(form) = match Form::<DeliverableForm>::from_request(request, &app).await {
        Ok(form) => form,
        Err(rejection) => return Ok(rejection.into_response()),
    };
    browser.csrf(&form.csrf)?;
    let data = match form.encoding.trim() {
        "" | "utf8" => form.content.into_bytes(),
        "base64" => STANDARD
            .decode(form.content.trim())
            .map_err(|_| Error::Bad("invalid base64 deliverable content"))?,
        _ => return Err(Error::Bad("unsupported deliverable encoding")),
    };
    pilot_store(&app)?
        .put_deliverable(
            Some(browser.credential()),
            PilotDeliverableInput {
                workspace_slug: slug,
                id: form.id.trim().to_owned(),
                title: form.title,
                summary: form.summary,
                filename: form.filename,
                content_type: form.content_type,
                data,
            },
            now(),
        )
        .await?;
    Ok(Redirect::to(ADMIN_PILOTS).into_response())
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct CsrfOnly {
    csrf: String,
}

pub async fn admin_delete_deliverable(
    State(app): State<App>,
    Path((slug, id)): Path<(String, String)>,
    request: Request,
) -> Result<Response> {
    let browser = admin_browser(&app, request.headers()).await?;
    let Form(form) = match Form::<CsrfOnly>::from_request(request, &app).await {
        Ok(form) => form,
        Err(rejection) => return Ok(rejection.into_response()),
    };
    browser.csrf(&form.csrf)?;
    pilot_store(&app)?
        .delete_deliverable(Some(browser.credential()), &slug, &id)
        .await?;
    Ok(Redirect::to(ADMIN_PILOTS).into_response())
}
