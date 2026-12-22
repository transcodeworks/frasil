//! A project grants a team, and a member is admitted to the team "from now
//! on" by a nearby invitation, on loopback beside a live peer: the
//! project's response breaks for her, and over her member connection she
//! asks a member for a snapshot of the project, takes it, reads what was
//! written there after the response, and writes (admission.md, 3.11 The
//! newcomer's snapshot, "A newcomer through a granted space"). The member
//! she asks is still on probation for the project in her view, as she
//! cannot judge the project's roster before the snapshot (transport.md,
//! 3.5 The roster check). Granting a space, following the granting space
//! and handing her device that space's log are the engine's calls, as an
//! application makes them today. Every wait has a deadline, and nothing
//! leaves the host.

use frasil::{Device, HistoryMode, Level, Options, Space, Storage};
use frasil_conformance::spawn_loopback;
use frasil_events::EventId;
use std::future::Future;
use std::time::Duration;

const DEADLINE: Duration = Duration::from_secs(60);

async fn within<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(DEADLINE, future)
        .await
        .expect("within the deadline")
}

/// Waits until `check` holds, polling.
async fn until<F, Fut>(mut check: F)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    within(async {
        while !check().await {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
}

async fn device(key: u8) -> Device {
    Device::open_with(
        Storage::Memory,
        &[key; 32],
        Options::new().loopback().local_discovery(),
    )
    .await
    .expect("a device")
}

/// A space's ID as the engine names it.
fn event_of(space: &Space) -> EventId {
    EventId(*space.id().as_bytes())
}

/// The note's text as `device` reads it in `space`, or nothing.
async fn text(device: &Device, space: EventId, stream: &[u8; 16]) -> String {
    device
        .engine()
        .document(&space, stream)
        .await
        .map(|doc| doc.get_text("body").to_string())
        .unwrap_or_default()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_team_member_admitted_from_now_on_reads_the_granted_project_over_member_connections() {
    let peer = spawn_loopback().await.unwrap();
    let alice = device(1).await;
    alice.connect(&peer.origin).await.unwrap();
    let team = alice.create_space().await.unwrap();
    let projects = alice.create_space().await.unwrap();
    let project = event_of(&projects);
    alice
        .engine()
        .grant_space(project, event_of(&team), Level::Write)
        .await
        .unwrap();
    let note = projects.create_document().unwrap();
    note.edit(|doc| doc.get_text("body").insert(0, "start"))
        .await
        .unwrap();
    let stream = note.id().as_bytes().to_owned();

    // Erin joins the team "from now on" over a nearby connection, which
    // leaves a member connection between her device and Alice's.
    let erin = device(2).await;
    let invitation = team
        .invite_with(Level::Write, HistoryMode::FromNowOn, "Erin", |_, _| async {
            true
        })
        .await
        .unwrap();
    within(erin.join(invitation.text(), "Erin", |_, _| async { true }))
        .await
        .unwrap();
    within(invitation.admitted()).await.unwrap();

    // The project's response to the team's change breaks for her.
    until(|| async {
        let _ = alice.engine().maintain(project).await;
        alice.engine().owed_responses(&project).await.is_empty()
    })
    .await;
    note.edit(|doc| {
        let body = doc.get_text("body");
        body.insert(body.len_unicode(), " later")
    })
    .await
    .unwrap();

    // Erin's device follows the project, and reads it once a member hands
    // her a snapshot.
    erin.engine().follow(project).await;
    erin.engine()
        .ingest(project, alice.engine().events(&project).await)
        .await
        .unwrap();
    erin.connect(&peer.origin).await.unwrap();
    until(|| async { text(&erin, project, &stream).await == "start later" }).await;
    assert!(
        !erin
            .engine()
            .read(&project, |r| r.secrets_held(&project))
            .await
            .unwrap(),
        "she holds no key of the project's past"
    );
    let erins = erin.space(projects.id()).await.unwrap();
    erins
        .document(note.id())
        .await
        .unwrap()
        .edit(|doc| {
            let body = doc.get_text("body");
            body.insert(body.len_unicode(), " erin")
        })
        .await
        .expect("Erin writes in the project");
    until(|| async { text(&alice, project, &stream).await == "start later erin" }).await;

    alice.close().await.unwrap();
    erin.close().await.unwrap();
    peer.shutdown().await;
}
