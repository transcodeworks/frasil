/**
 * Where a space stands with the test peer, in the browser: a device that connects after another
 * wrote is caught up once it holds everything the peer listed, with nothing more to poll for; it is
 * away while paused, and caught up again on resume. Each change of the state raises one
 * `"syncChanged"` event.
 */
import { expect, test } from "@playwright/test";
import { devicePage, uniqueName } from "./harness.js";

test("a device is caught up once it holds what the peer listed, away while paused, and back on resume", async ({
  browser,
}) => {
  const alice = await devicePage(browser);
  const bob = await devicePage(browser);
  const bobs = await bob.page.evaluate((n) => window.agent.create(n), uniqueName("sync"));
  await alice.page.evaluate((n) => window.agent.create(n), uniqueName("sync"));
  const space = await alice.page.evaluate(() => window.agent.createSpace());
  await alice.page.evaluate(([s, id, keys]) => window.agent.grant(s, id, keys), [
    space,
    bobs.id,
    bobs.keys,
  ] as const);
  const events = await alice.page.evaluate((s) => window.agent.signedEvents(s), space);
  const doc = await alice.page.evaluate((s) => window.agent.createDocument(s), space);
  for (let word = 0; word < 50; word += 1) {
    await alice.page.evaluate(([s, d, w]) => window.agent.edit(s, d, 0, 0, `${w} `), [
      space,
      doc,
      word,
    ] as const);
  }
  const written = await alice.page.evaluate(([s, d]) => window.agent.text(s, d), [
    space,
    doc,
  ] as const);
  await alice.page.evaluate(() => window.agent.connect());
  await alice.page.evaluate((s) => window.agent.durable(s), space);

  await bob.page.evaluate((s) => window.agent.follow(s), space);
  await bob.page.evaluate(([s, e]) => window.agent.ingest(s, e), [space, events] as const);
  const steps = await bob.page.evaluate(
    async ([s, d]) => {
      // @ts-expect-error the harness keeps the public device for scenarios
      const device = window.agent.device as import("../../src/index.js").Device;
      const space = await device.space(s);
      const told: string[] = [];
      const events = device.events();
      void (async () => {
        for await (const event of events) {
          if (event.kind === "syncChanged" && event.space === s) told.push(event.state);
        }
      })();
      const out: unknown[] = [(await space.syncStatus()).state];
      await window.agent.connect();
      const status = await space.waitCaughtUp(30_000);
      out.push(status.state, status.sources, status.caughtUpWith, status.caughtUpAt !== null);
      out.push(await (await space.document(d)).text("body"));
      out.push((await space.waitCaughtUpWithPeer(0)).state);
      space.pauseSync();
      const paused = await space.syncStatus();
      out.push(paused.state, paused.paused);
      space.resumeSync();
      out.push((await space.waitCaughtUp(30_000)).state);
      for (let tries = 0; told.length < 5 && tries < 100; tries += 1) {
        await new Promise((resolve) => setTimeout(resolve, 50));
      }
      events.close();
      out.push(told);
      return out;
    },
    [space, doc] as const,
  );
  const origin = new URL(bob.page.url()).origin;
  expect(steps).toEqual([
    "notYet",
    "caughtUp",
    [{ source: { peer: origin }, listed: true, caughtUp: true }],
    [{ peer: origin }],
    true,
    written,
    "caughtUp",
    "away",
    true,
    "caughtUp",
    ["catchingUp", "caughtUp", "away", "catchingUp", "caughtUp"],
  ]);
  for (const { page } of [alice, bob]) {
    await page.evaluate(() => window.agent.close());
    await page.context().close();
  }
});
