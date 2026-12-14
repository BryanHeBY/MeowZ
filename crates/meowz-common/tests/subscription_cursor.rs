#![cfg(feature = "logbook")]

use std::collections::BTreeMap;

use meowz_common::logbook::{self, kind, Entry, Level, Page, Query};

const SUBJECT: &str = "scheduled-fixture";
const CONFLICT: &str = "Configuration changed on disk. Reload and try again.";

#[derive(Default)]
struct Reader {
    cursor: u64,
    by_id: BTreeMap<u64, Entry>,
}

impl Reader {
    fn apply(&mut self, page: &Page) {
        assert!(!page.more, "the fixture uses complete pages");
        for entry in &page.entries {
            if self
                .by_id
                .get(&entry.id)
                .is_none_or(|known| entry.rev > known.rev)
            {
                self.by_id.insert(entry.id, entry.clone());
            }
        }
        self.cursor = self.cursor.max(page.rev);
    }

    fn latest(&self) -> &Entry {
        self.by_id.last_key_value().unwrap().1
    }
}

fn query(since: Option<u64>) -> Query {
    Query {
        since,
        kind: Some(kind::SUBSCRIPTION_UPDATE.into()),
        subject: Some(SUBJECT.into()),
        ..Default::default()
    }
}

fn poll(since: Option<u64>) -> Page {
    logbook::query(&query(since)).unwrap().unwrap()
}

fn conflict() {
    logbook::event(kind::SUBSCRIPTION_UPDATE, Level::Error, CONFLICT)
        .subject(SUBJECT)
        .field("runtime_applied", true)
        .field("persisted", false)
        .field("error", CONFLICT)
        .coalesce()
        .record();
}

fn recovered() {
    logbook::event(kind::SUBSCRIPTION_UPDATE, Level::Info, "Saved after reload")
        .subject(SUBJECT)
        .field("runtime_applied", true)
        .field("persisted", true)
        .record();
}

#[test]
fn folded_conflict_and_delayed_pages_keep_the_newest_event() {
    let dir = tempfile::tempdir().unwrap();
    logbook::install(dir.path(), Default::default()).unwrap();

    conflict();
    let original = poll(None);
    let mut reader = Reader::default();
    reader.apply(&original);
    let original_id = reader.latest().id;
    assert_eq!(reader.latest().count, 1);
    assert_eq!(reader.latest().fields["persisted"].as_bool(), Some(false));

    conflict();
    let folded = poll(Some(reader.cursor));
    assert_eq!(folded.entries.len(), 1);
    assert_eq!(folded.entries[0].id, original_id);
    assert!(folded.entries[0].rev > original.entries[0].rev);
    reader.apply(&folded);
    assert_eq!(reader.latest().count, 2);
    let folded_cursor = reader.cursor;
    reader.apply(&original);
    reader.apply(&folded);
    assert_eq!(reader.latest().count, 2);
    assert_eq!(reader.by_id.len(), 1);
    assert_eq!(reader.cursor, folded_cursor);
    println!("fold: same_id=true count=2 stale_and_duplicate_pages_idempotent=true");

    logbook::event(kind::SUBSCRIPTION_UPDATE, Level::Info, "Different subject")
        .subject("another-fixture")
        .record();
    let empty_delta = poll(Some(reader.cursor));
    assert!(empty_delta.entries.is_empty());
    assert!(empty_delta.rev > reader.cursor);
    let serialized = serde_json::to_value(&empty_delta).unwrap();
    assert_eq!(serialized["rev"].as_u64(), Some(empty_delta.rev));
    assert_eq!(serialized["more"].as_bool(), Some(false));
    reader.apply(&empty_delta);
    println!("cursor: filtered_empty_page_advances_global_rev=true fields=entries,rev,more");

    recovered();
    let recovered_page = poll(Some(reader.cursor));
    assert_eq!(recovered_page.entries.len(), 1);
    reader.apply(&recovered_page);
    let recovered_id = reader.latest().id;
    assert!(recovered_id > original_id);
    assert_eq!(reader.latest().fields["persisted"].as_bool(), Some(true));

    // Uninstall flushes the held repeat. Its record revision can become newer
    // than the recovery while its original event identity stays the same.
    logbook::uninstall();
    let late_fold = logbook::read(dir.path(), &query(Some(recovered_page.rev))).unwrap();
    assert_eq!(late_fold.entries.len(), 1);
    let late_error = &late_fold.entries[0];
    assert_eq!(late_error.id, original_id);
    assert!(late_error.rev > recovered_page.rev);
    assert_eq!(late_error.count, 2);
    assert_eq!(late_error.fields["error"].as_str(), Some(CONFLICT));
    reader.apply(&late_fold);
    let final_cursor = reader.cursor;
    for page in [&late_fold, &original, &folded, &recovered_page] {
        reader.apply(page);
    }
    assert_eq!(reader.latest().id, recovered_id);
    assert_eq!(reader.latest().fields["persisted"].as_bool(), Some(true));
    assert_eq!(reader.by_id.len(), 2);
    assert_eq!(reader.by_id[&original_id].count, 2);
    assert_eq!(reader.cursor, final_cursor);
    println!("late_fold: revision_newer_than_recovery=true historical_conflict_retained=true latest_persisted=true");

    // A new failed retry after recovery has a new event ID and must surface.
    logbook::install(dir.path(), Default::default()).unwrap();
    conflict();
    let new_conflict = poll(Some(reader.cursor));
    reader.apply(&new_conflict);
    reader.apply(&new_conflict);
    assert!(reader.latest().id > recovered_id);
    assert_eq!(reader.latest().level, Level::Error);
    assert_eq!(reader.latest().count, 1);
    assert_eq!(reader.latest().fields["persisted"].as_bool(), Some(false));
    assert_eq!(reader.by_id.len(), 3);
    logbook::uninstall();
    println!("new_retry: accepted_as_new_conflict=true duplicate_does_not_create_event=true");
}
