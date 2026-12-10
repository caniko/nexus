use super::*;
use crate::db::admin::{
    Bounds, MAX_TOKEN_TIMESTAMP, MIN_TOKEN_TIMESTAMP, audit_title, entry_sort_key,
    principal_fields, review_label_prefix, review_version, token_fields,
};

pub(super) fn principal_search(id: &str, issuer: &str, subject: &str) -> [String; 3] {
    principal_fields(id, issuer, subject).map(str::to_lowercase)
}

pub(super) fn token_search(token: &Token) -> [String; 6] {
    token_fields(token).map(|field| field.to_lowercase())
}

pub(super) struct EntryProjection {
    pub fields: [String; 3],
    pub sort_key: Option<[i64; 2]>,
    pub label: String,
}

impl EntryProjection {
    pub fn new(id: &str, track_id: &str, subject: Option<&str>, doc: &Value, audit: bool) -> Self {
        let fields = [id, track_id, subject.unwrap_or_default()].map(str::to_lowercase);
        let label = if audit {
            audit_title(doc).to_lowercase()
        } else {
            review_label_prefix(doc, &review_version(doc)).to_lowercase()
        };
        Self {
            fields,
            sort_key: entry_sort_key(doc),
            label,
        }
    }
}

const ENTRY_KINDS: [(TrackKind, &str, &str, &str); 2] = [
    (
        TrackKind::Dandi,
        "reviews",
        "state",
        "COALESCE(admin_label, lower(COALESCE(dandiset_version, 'N/A')) || ' · ' ||
            lower(split_part(COALESCE(source_created_at, 'Date unavailable'), 'T', 1)) || ' · ')
            || CASE WHEN published_at IS NULL THEN 'private' ELSE 'published' END",
    ),
    (
        TrackKind::Audit,
        "audit_bundles",
        "'pending'",
        "COALESCE(admin_label, lower(COALESCE(document->>'title', 'Audit bundle')))",
    ),
];

#[derive(Clone, Copy)]
enum ProjectionTable {
    Entry { audit: bool },
    Principals,
    Tokens,
}

impl ProjectionTable {
    fn name(self) -> &'static str {
        match self {
            Self::Entry { audit } => ENTRY_KINDS[usize::from(audit)].1,
            Self::Principals => "principals",
            Self::Tokens => "api_tokens",
        }
    }

    async fn backfill(self, pool: &PgPool) -> Result<()> {
        match self {
            Self::Entry { audit } => backfill_entries(pool, audit).await,
            Self::Principals => backfill_principals(pool).await,
            Self::Tokens => backfill_tokens(pool).await,
        }
    }
}

async fn projected_snapshot<'a>(
    pool: &'a PgPool,
    tables: &[ProjectionTable],
) -> Result<Transaction<'a, Postgres>> {
    loop {
        // The guard and page must see the same rows even if an old writer
        // inserts an unprojected row concurrently.
        let mut tx = pool
            .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .await?;
        let mut missing = None;
        for &table in tables {
            let sql = format!(
                "SELECT EXISTS (SELECT 1 FROM {} WHERE admin_search IS NULL LIMIT 1)",
                table.name()
            );
            if sqlx::query_scalar(&sql).fetch_one(&mut *tx).await? {
                missing = Some(table);
                break;
            }
        }
        let Some(table) = missing else {
            return Ok(tx);
        };
        tx.rollback().await?;
        table.backfill(pool).await?;
    }
}

impl PgStore {
    pub(super) async fn admin_entry_page(
        &self,
        query: &AdminEntryQuery<'_>,
        audit: bool,
    ) -> Result<AdminPage<Entry>> {
        if query.q.contains('\0') {
            return Ok(AdminPage::default());
        }
        let (kind, _, state, label) = ENTRY_KINDS[usize::from(audit)];
        let mut tx = projected_snapshot(&self.pool, &[ProjectionTable::Entry { audit }]).await?;
        let effective =
            format!("CASE WHEN published_at IS NOT NULL THEN 'published' ELSE {state} END");
        let subject = if audit { "''" } else { "lower(dandiset_id)" };
        let sql = entries_sql(kind, &format!(
            "WHERE track_id = ANY($1) AND ($2 = '' OR ({effective}) = $2)
             AND ($3 = '' OR strpos(({effective}) COLLATE \"C\", $3) > 0
                 OR nexus_admin_matches(COALESCE(admin_search, ARRAY[lower(id), lower(track_id), {subject}]), $3)
                 OR strpos(({label}) COLLATE \"C\", $3) > 0)
             ORDER BY (CASE WHEN admin_search IS NULL THEN
                 COALESCE(admin_created_at, ARRAY[
                     floor(extract(epoch FROM created_at))::bigint,
                     mod(extract(microseconds FROM created_at), 1000000)::bigint * 1000
                 ])
                 ELSE admin_created_at END) DESC NULLS LAST, id COLLATE \"C\", track_id COLLATE \"C\"
             OFFSET $4 LIMIT $5"
        ));
        let bounds = Bounds::new(query.page, query.page_size);
        let rows = sqlx::query_as::<_, StoredEntry>(&sql)
            .bind(query.track_ids)
            .bind(query.state)
            .bind(query.q)
            .bind(bounds.offset)
            .bind(bounds.limit())
            .fetch_all(&mut *tx)
            .await?;
        tx.commit().await?;
        let page = bounds.finish(rows);
        Ok(AdminPage {
            rows: page
                .rows
                .into_iter()
                .map(StoredEntry::decode)
                .collect::<Result<_>>()?,
            has_next: page.has_next,
        })
    }
}

pub(super) async fn principal_page(
    pool: &PgPool,
    q: &str,
    page: u32,
    page_size: usize,
) -> Result<AdminPage<Principal>> {
    if q.contains('\0') {
        return Ok(AdminPage::default());
    }
    let mut tx = projected_snapshot(pool, &[ProjectionTable::Principals]).await?;
    let bounds = Bounds::new(page, page_size);
    let rows = sqlx::query_as(
        "SELECT id, issuer, subject, disabled_at FROM principals
         WHERE $1 = '' OR nexus_admin_matches(COALESCE(admin_search, ARRAY[lower(id), lower(issuer), lower(subject)]), $1)
             OR strpos((CASE WHEN disabled_at IS NULL THEN 'active' ELSE 'disabled' END) COLLATE \"C\", $1) > 0
         ORDER BY id COLLATE \"C\" OFFSET $2 LIMIT $3",
    ).bind(q).bind(bounds.offset).bind(bounds.limit()).fetch_all(&mut *tx).await?;
    tx.commit().await?;
    Ok(bounds.finish(rows))
}

#[derive(sqlx::FromRow)]
struct TokenWithSubject {
    #[sqlx(flatten)]
    token: Token,
    subject: Option<String>,
}

pub(super) async fn token_page(
    pool: &PgPool,
    query: &AdminTokenQuery<'_>,
) -> Result<AdminPage<(Token, Option<String>)>> {
    if query.q.contains('\0') {
        return Ok(AdminPage::default());
    }
    let tables: &[_] = if query.owner_filter.is_none() && !query.q.is_empty() {
        &[ProjectionTable::Tokens, ProjectionTable::Principals]
    } else {
        &[ProjectionTable::Tokens]
    };
    let mut tx = projected_snapshot(pool, tables).await?;
    let bounds = Bounds::new(query.page, query.page_size);
    let sql = format!(
        "SELECT {TOKEN_COLS}, owner.subject FROM api_tokens AS t
         LEFT JOIN LATERAL (
             SELECT subject, COALESCE(admin_search[1], lower(id)) AS id_search,
                 COALESCE(admin_search[3], lower(subject)) AS subject_search
             FROM principals WHERE id = t.principal_id AND $1::text IS NULL
         ) AS owner ON true
         WHERE ($1 IS NULL OR t.principal_id = $1)
             AND ($2 = '' OR nexus_admin_matches(COALESCE(t.admin_search, ARRAY[
                 lower(t.id), lower(COALESCE(managed_name, '')),
                 lower(COALESCE(array_to_string(track_scope, ', '), 'all')),
                 lower(COALESCE(array_to_string(subject_allowlist, ', '), 'all')),
                 lower(array_to_string(scopes, ' ')),
                 CASE WHEN managed_name IS NULL THEN 'user-minted' ELSE 'managed' END
             ]), $2) OR nexus_admin_matches(ARRAY[
                 nexus_admin_token_timestamp(expires_at, $4, $5),
                 nexus_admin_token_timestamp(last_used_at, $4, $5),
                 CASE WHEN revoked_at IS NOT NULL THEN 'revoked' WHEN expires_at <= $3 THEN 'expired' ELSE 'active' END,
                 owner.id_search, owner.subject_search
             ], $2))
         ORDER BY t.id COLLATE \"C\" OFFSET $6 LIMIT $7"
    );
    let rows = sqlx::query_as::<_, TokenWithSubject>(&sql)
        .bind(query.owner_filter)
        .bind(query.q)
        .bind(query.now)
        .bind(MIN_TOKEN_TIMESTAMP)
        .bind(MAX_TOKEN_TIMESTAMP)
        .bind(bounds.offset)
        .bind(bounds.limit())
        .fetch_all(&mut *tx)
        .await?;
    tx.commit().await?;
    let page = bounds.finish(rows);
    Ok(AdminPage {
        rows: page
            .rows
            .into_iter()
            .map(|row| (row.token, row.subject))
            .collect(),
        has_next: page.has_next,
    })
}

// Run after SQLx installs the columns. Commit each batch before acquiring the
// next set of row locks; a retry skips already-projected rows.
pub(super) async fn backfill(pool: &PgPool) -> Result<()> {
    for table in [
        ProjectionTable::Entry { audit: false },
        ProjectionTable::Entry { audit: true },
        ProjectionTable::Principals,
        ProjectionTable::Tokens,
    ] {
        table.backfill(pool).await?;
    }
    Ok(())
}

async fn backfill_entries(pool: &PgPool, audit: bool) -> Result<()> {
    let (kind, table, _, _) = ENTRY_KINDS[usize::from(audit)];
    let sql = entries_sql(
        kind,
        "WHERE admin_search IS NULL AND ($1::text IS NULL OR (track_id, id) > ($1, $2::text))
         ORDER BY track_id, id LIMIT 32 FOR UPDATE",
    );
    let update = format!(
        "UPDATE {table} SET admin_search=$3, admin_created_at=$4, admin_label=$5 WHERE track_id=$1 AND id=$2"
    );
    let mut cursor = None::<(String, String)>;
    loop {
        let mut tx = pool.begin().await?;
        let rows = sqlx::query_as::<_, StoredEntry>(&sql)
            .bind(cursor.as_ref().map(|(track, _)| track))
            .bind(cursor.as_ref().map(|(_, id)| id))
            .fetch_all(&mut *tx)
            .await?;
        if rows.is_empty() {
            break;
        }
        for row in rows {
            let entry = row.decode()?;
            let projection = EntryProjection::new(
                &entry.id,
                &entry.track_id,
                entry.dandiset_id.as_deref(),
                &entry.document,
                audit,
            );
            sqlx::query(&update)
                .bind(&entry.track_id)
                .bind(&entry.id)
                .bind(&projection.fields[..])
                .bind(projection.sort_key.as_ref().map(|key| &key[..]))
                .bind(projection.label)
                .execute(&mut *tx)
                .await?;
            cursor = Some((entry.track_id, entry.id));
        }
        tx.commit().await?;
    }
    Ok(())
}

async fn backfill_principals(pool: &PgPool) -> Result<()> {
    let mut cursor = None::<String>;
    loop {
        let mut tx = pool.begin().await?;
        let rows = sqlx::query_as::<_, Principal>(
            "SELECT id, issuer, subject, disabled_at FROM principals
             WHERE admin_search IS NULL AND ($1::text IS NULL OR id > $1) ORDER BY id LIMIT 256 FOR UPDATE"
        ).bind(cursor.as_deref()).fetch_all(&mut *tx).await?;
        if rows.is_empty() {
            break;
        }
        for p in rows {
            sqlx::query("UPDATE principals SET admin_search=$2 WHERE id=$1")
                .bind(&p.id)
                .bind(&principal_search(&p.id, &p.issuer, &p.subject)[..])
                .execute(&mut *tx)
                .await?;
            cursor = Some(p.id);
        }
        tx.commit().await?;
    }
    Ok(())
}

async fn backfill_tokens(pool: &PgPool) -> Result<()> {
    let sql = format!("SELECT {TOKEN_COLS} FROM api_tokens
        WHERE admin_search IS NULL AND ($1::text IS NULL OR id > $1) ORDER BY id LIMIT 256 FOR UPDATE");
    let mut cursor = None::<String>;
    loop {
        let mut tx = pool.begin().await?;
        let rows = sqlx::query_as::<_, Token>(&sql)
            .bind(cursor.as_deref())
            .fetch_all(&mut *tx)
            .await?;
        if rows.is_empty() {
            break;
        }
        for token in rows {
            sqlx::query("UPDATE api_tokens SET admin_search=$2 WHERE id=$1")
                .bind(&token.id)
                .bind(&token_search(&token)[..])
                .execute(&mut *tx)
                .await?;
            cursor = Some(token.id);
        }
        tx.commit().await?;
    }
    Ok(())
}
