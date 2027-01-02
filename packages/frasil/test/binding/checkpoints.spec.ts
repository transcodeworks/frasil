/**
 * Checkpoints through the browser package: the device's policy, a checkpoint proposed by hand in
 * a space this device administers alone, what the space needs of a later version, the device
 * list's checkpoints of a device of no person, and a checkpoint whose record uses a feature, with
 * the features each device states.
 */
import { expect, test } from "@playwright/test";
import { devicePage, uniqueName } from "./harness.js";

test("an administrator proposes a checkpoint and follows it", async ({ browser }) => {
  const alice = await devicePage(browser);
  await alice.page.evaluate((name) => window.agent.create(name), uniqueName("checkpoints"));
  const seen = await alice.page.evaluate(async () => {
    // @ts-expect-error the harness keeps the public device for scenarios
    const device = window.agent.device as import("../../src/index.js").Device;
    const opened = device.checkpointPolicy();
    device.setCheckpointPolicy({ propose: false });
    const policy = device.checkpointPolicy();
    const space = await device.createSpace();
    const rank = await space.myRank();
    const before = await space.checkpoints();
    const checkpoint = await space.proposeCheckpoint();
    const after = await space.checkpoints();
    const late = await space.lateChanges();
    const update = await space.updateState();
    const list = await device.listCheckpoints();
    let listRefused: string | undefined;
    try {
      await device.proposeListCheckpoint();
    } catch (error) {
      listRefused = (error as import("../../src/index.js").FrasilError).code;
    }
    device.setCheckpointPolicy({});
    return {
      rank,
      opened,
      policy,
      reset: device.checkpointPolicy(),
      before,
      checkpoint,
      after,
      late,
      update,
      list,
      listRefused,
    };
  });
  // The default proposes and forgets nothing.
  const defaults = {
    propose: true,
    forget: false,
    rosterEvents: 1024,
    frameBytes: 4 * 1024 * 1024,
  };
  expect(seen.opened).toEqual(defaults);
  expect(seen.policy).toEqual({ ...defaults, propose: false });
  expect(seen.reset).toEqual(defaults);
  // The space's creator holds the top rank.
  expect(seen.rank).toBe(255);
  expect(seen.before.inEffect).toBeNull();
  expect(seen.before.epoch).toBe(0);
  expect(seen.before.pending).toEqual([]);
  expect(seen.checkpoint).toMatch(/^[0-9a-f]{64}$/);
  expect(seen.after.following).toBe(seen.checkpoint);
  expect(seen.after.bad).toEqual([]);
  expect(seen.after.withheld).toEqual([]);
  expect(seen.after.rivals).toEqual([]);
  expect(seen.late).toEqual([]);
  // Nothing announced, nothing used that this build lacks.
  expect(seen.update).toEqual({ need: "none", missing: [], askedBy: [] });
  expect(seen.list).toEqual({ inEffect: null, pending: [], forgot: false, rivals: [] });
  expect(seen.listRefused).toBe("not_allowed");
  await alice.page.evaluate(() => window.agent.close());
  await alice.page.context().close();
});

test("a checkpoint whose record uses a feature tells who has not stated it", async ({
  browser,
}) => {
  const alice = await devicePage(browser);
  const bob = await devicePage(browser);
  const bobKeys = await bob.page.evaluate((name) => window.agent.create(name), uniqueName("bob"));
  await alice.page.evaluate((name) => window.agent.create(name), uniqueName("alice"));

  // Alice checkpoints her space alone, grants Bob's device `read`, and keeps them at the peer.
  const space = await alice.page.evaluate(async () => {
    // @ts-expect-error the harness keeps the public device for scenarios
    const device = window.agent.device as import("../../src/index.js").Device;
    device.setCheckpointPolicy({ propose: false });
    const space = await device.createSpace();
    await space.proposeCheckpoint();
    for (;;) {
      if ((await space.checkpoints()).inEffect !== null) break;
      await new Promise((resolve) => setTimeout(resolve, 50));
    }
    return space.id;
  });
  await alice.page.evaluate(([s, id, k]) => window.agent.grant(s, id, k, "read"), [
    space,
    bobKeys.id,
    bobKeys.keys,
  ] as const);
  await alice.page.evaluate(() => window.agent.connect());
  await alice.page.evaluate((s) => window.agent.durable(s), space);
  const events = await alice.page.evaluate((s) => window.agent.signedEvents(s), space);
  await bob.page.evaluate((s) => window.agent.follow(s), space);
  const ingested = await bob.page.evaluate(([s, e]) => window.agent.ingest(s, e), [
    space,
    events,
  ] as const);
  expect(ingested.refused).toEqual([]);
  await bob.page.evaluate(() => window.agent.connect());

  // Alice raises Bob to `administer` after the checkpoint in effect. His device enrols in its
  // slot at its upkeep and writes nothing else; once Alice holds what he wrote, his device closes.
  await alice.page.evaluate(([s, id]) => window.agent.setLevel(s, id, "administer"), [
    space,
    bobKeys.id,
  ] as const);
  await alice.page.evaluate((s) => window.agent.flush(s), space);
  const aliceWrote = (await alice.page.evaluate((s) => window.agent.signedEvents(s), space)).length;
  await bob.page.evaluate((s) => window.agent.waitLevel(s, "administer"), space);
  const bobHolds = await bob.page.evaluate(
    async ([s, theirs]) => {
      // Bob enrols as he takes the raise: once he holds more than Alice wrote, his enrolment is
      // among them.
      for (;;) {
        if ((await window.agent.signedEvents(s)).length > theirs) break;
        await new Promise((resolve) => setTimeout(resolve, 50));
      }
      await window.agent.flush(s);
      return (await window.agent.signedEvents(s)).length;
    },
    [space, aliceWrote] as const,
  );
  await alice.page.evaluate(
    async ([s, count]) => {
      for (;;) {
        if ((await window.agent.signedEvents(s)).length >= count) return;
        await new Promise((resolve) => setTimeout(resolve, 50));
      }
    },
    [space, bobHolds] as const,
  );
  await bob.page.evaluate(() => window.agent.close());

  // Alice writes, then proposes: the record names Bob's slot in the second form, and waits for
  // Bob, who has stated no features.
  const seen = await alice.page.evaluate(async (s) => {
    const records = await window.agent.createRecords(s);
    await window.agent.writeCell(s, records, "tasks", "t1", "title", "plan", true);
    // @ts-expect-error the harness keeps the public device for scenarios
    const device = window.agent.device as import("../../src/index.js").Device;
    const space = await device.space(s);
    const checkpoint = await space.proposeCheckpoint();
    const status = await space.checkpoints();
    const features = await space.deviceFeatures();
    return { checkpoint, status, features, alice: device.id };
  }, space);
  expect(seen.status.pending).toHaveLength(1);
  const pending = seen.status.pending[0];
  expect(pending?.id).toBe(seen.checkpoint);
  expect(pending?.uses).toEqual([4]);
  expect(pending?.waitingFor).toEqual([bobKeys.id]);
  expect(pending?.notStated).toEqual([bobKeys.id]);
  expect(pending?.slotsLeftOut).toEqual([]);
  const of = (id: string) => seen.features.find((device) => device.device === id);
  expect(of(seen.alice)?.level).toBe("administer");
  expect(of(seen.alice)?.stated).toContain(4);
  expect(of(seen.alice)?.missing).toEqual([]);
  expect(of(bobKeys.id)).toEqual({
    device: bobKeys.id,
    level: "administer",
    stated: null,
    missing: [],
  });
  expect(alice.errors).toEqual([]);
  expect(bob.errors).toEqual([]);
  await alice.page.evaluate(() => window.agent.close());
  await alice.page.context().close();
  await bob.page.context().close();
});
